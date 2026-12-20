#!/usr/bin/env python3
# =============================================================================
# VAPT Toolkit - Vulnerability Assessment and Penetration Testing Toolkit
# =============================================================================
#
# Author: Keith Pachulski
# Company: Red Cell Security, LLC
# Email: keith@redcellsecurity.org
# Website: www.redcellsecurity.org
#
# Copyright (c) 2026 Keith Pachulski. All rights reserved.
#
# License: This software is licensed under the MIT License.
#          You are free to use, modify, and distribute this software
#          in accordance with the terms of the license.
#
# Purpose: Administrative CLI for the darkweb recon subsystem. Creates admins and
#          operators, lists users, resets a user's password, deletes one user or
#          purges every account, lists, creates and deletes workspaces, and
#          assigns operators to them, bootstrapping the runtime venv on first
#          use.
#
# DISCLAIMER: This software is provided "as-is," without warranty of any kind,
#             express or implied, including but not limited to the warranties
#             of merchantability, fitness for a particular purpose, and non-infringement.
#             In no event shall the authors or copyright holders be liable for any claim,
#             damages, or other liability, whether in an action of contract, tort, or otherwise,
#             arising from, out of, or in connection with the software or the use or other dealings
#             in the software.
#
# NOTICE: This toolkit is intended for authorized security testing only.
#         Users are responsible for ensuring compliance with all applicable laws
#         and regulations. Unauthorized use of these tools may violate local,
#         state, federal, and international laws.
#
# =============================================================================

"""Administrative CLI for user and workspace management."""

import os
import sys

# Build or refresh the venv when needed, then continue under it (install.py).
import install  # noqa: E402  stdlib-only

install.bootstrap()

import argparse
import getpass

import db
from config import Config
from console.auth import hash_password


def _ensure():
    Config().ensure_dirs()
    db.init_db()


def cmd_create_admin(args):
    _ensure()
    if db.get_user_by_username(args.username):
        print("user already exists")
        return 1
    password = args.password or getpass.getpass("password: ")
    if not password:
        print("password required")
        return 1
    db.create_user(args.username, hash_password(password), "admin")
    print("created admin %s" % args.username)
    return 0


def cmd_create_user(args):
    _ensure()
    if args.role not in ("admin", "operator"):
        print("role must be admin or operator")
        return 1
    if db.get_user_by_username(args.username):
        print("user already exists")
        return 1
    password = args.password or getpass.getpass("password: ")
    if not password:
        print("password required")
        return 1
    db.create_user(args.username, hash_password(password), args.role)
    print("created %s %s" % (args.role, args.username))
    return 0


def cmd_list_users(args):
    _ensure()
    for user in db.list_users():
        state = "active" if user["active"] else "disabled"
        print("%d\t%s\t%s\t%s" % (user["id"], user["username"], user["role"], state))
    return 0


def cmd_reset_password(args):
    _ensure()
    user = db.get_user_by_username(args.username)
    if user is None:
        print("no such user (see list-users)")
        return 1
    password = args.password or getpass.getpass("new password for %s: " % args.username)
    if not password:
        print("password required")
        return 1
    if not args.password and getpass.getpass("again: ") != password:
        print("passwords did not match")
        return 1
    db.set_user_password(user["id"], hash_password(password))
    print("password reset for %s (account re-enabled)" % args.username)
    return 0


def cmd_delete_user(args):
    _ensure()
    user = db.get_user_by_username(args.username)
    if user is None:
        print("no such user (see list-users)")
        return 1
    db.delete_user(user["id"])
    print("deleted user %s" % args.username)
    return 0


def cmd_purge_users(args):
    _ensure()
    users = db.list_users()
    if not users:
        print("no users to purge")
        return 0
    if not args.yes:
        print("this deletes %d account(s): %s" % (len(users), ", ".join(u["username"] for u in users)))
        print("workspaces, findings and history are kept")
        if input("type purge to confirm: ").strip() != "purge":
            print("nothing deleted")
            return 1
    removed = db.delete_all_users()
    print("deleted %d account(s); create a new admin with: python3 manage.py create-admin "
          "--username <name>" % removed)
    return 0


def cmd_create_workspace(args):
    _ensure()
    if db.get_workspace_by_name(args.name):
        print("workspace already exists")
        return 1
    wid = db.create_workspace(args.name, args.client, None)
    print("created workspace %s id %d" % (args.name, wid))
    return 0


def cmd_list_workspaces(args):
    _ensure()
    for ws in db.list_workspaces():
        print("%d\t%s\t%s" % (ws["id"], ws["name"], ws.get("client") or ""))
    return 0


def cmd_delete_workspace(args):
    _ensure()
    ws = db.get_workspace_by_name(args.name)
    if ws is None:
        print("no such workspace (see list-workspaces)")
        return 1
    if not args.yes:
        print("this deletes workspace %s with its watch terms, schedules, runs, findings "
              "and analyses" % ws["name"])
        if input("type the workspace name to confirm: ").strip() != ws["name"]:
            print("nothing deleted")
            return 1
    db.delete_workspace(ws["id"])
    import shutil
    shutil.rmtree(os.path.join(Config().data_dir, "evidence", "ws%d" % ws["id"]), ignore_errors=True)
    print("deleted workspace %s; restart a running console so its scheduler drops the "
          "workspace's schedules" % ws["name"])
    return 0


def cmd_assign(args):
    _ensure()
    user = db.get_user_by_username(args.username)
    if user is None:
        print("no such user")
        return 1
    workspace = db.get_workspace_by_name(args.workspace)
    if workspace is None:
        print("no such workspace")
        return 1
    db.add_membership(user["id"], workspace["id"])
    print("assigned %s to %s" % (args.username, args.workspace))
    return 0


def build_parser():
    parser = argparse.ArgumentParser(description="darkweb recon management")
    sub = parser.add_subparsers(dest="command", required=True)

    admin = sub.add_parser("create-admin", help="create an admin user")
    admin.add_argument("--username", required=True)
    admin.add_argument("--password")
    admin.set_defaults(func=cmd_create_admin)

    user = sub.add_parser("create-user", help="create an operator or admin user")
    user.add_argument("--username", required=True)
    user.add_argument("--password")
    user.add_argument("--role", default="operator")
    user.set_defaults(func=cmd_create_user)

    listing = sub.add_parser("list-users", help="list all users")
    listing.set_defaults(func=cmd_list_users)

    reset = sub.add_parser("reset-password", help="set a new password for a user")
    reset.add_argument("--username", required=True)
    reset.add_argument("--password", help="omit to be prompted (keeps it out of shell history)")
    reset.set_defaults(func=cmd_reset_password)

    delete = sub.add_parser("delete-user", help="delete one user")
    delete.add_argument("--username", required=True)
    delete.set_defaults(func=cmd_delete_user)

    purge = sub.add_parser("purge-users", help="delete every user account")
    purge.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
    purge.set_defaults(func=cmd_purge_users)

    workspace = sub.add_parser("create-workspace", help="create a workspace")
    workspace.add_argument("--name", required=True)
    workspace.add_argument("--client", default=None)
    workspace.set_defaults(func=cmd_create_workspace)

    wslist = sub.add_parser("list-workspaces", help="list all workspaces")
    wslist.set_defaults(func=cmd_list_workspaces)

    wsdel = sub.add_parser("delete-workspace", help="delete a workspace and everything in it")
    wsdel.add_argument("--name", required=True)
    wsdel.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
    wsdel.set_defaults(func=cmd_delete_workspace)

    assign = sub.add_parser("assign", help="assign a user to a workspace")
    assign.add_argument("--username", required=True)
    assign.add_argument("--workspace", required=True)
    assign.set_defaults(func=cmd_assign)

    return parser


def main():
    args = build_parser().parse_args()
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
