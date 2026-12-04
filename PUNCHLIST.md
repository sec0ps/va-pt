# va-pt punchlist

Work agreed but not yet scheduled. Newest entries at the bottom of each section.

## spectrum_analysis

- Headless survey mode. Run with no GUI, write the session database, and
  produce the report on exit, so a kit or dropbox can survey unattended and be
  collected later.
- Protect data at rest. The session database, IQ clips, and reports are plain
  files. Encrypt the database or the whole session directory before kits cross
  borders with client survey data on them.
- Smaller, portable clips. Clips store 8 bit samples as 32 bit floats, four
  times larger than needed. Store native 8 bit and add SigMF export so clips
  open directly in inspectrum, URH, and GNU Radio.
- Verify the regional bands. The Asia and Australia allocations in
  band_plan.py were written from general knowledge and have not been checked
  against ACMA or the national regulators in Asia. Marine VHF and CB channel
  numbering are also missing.
- Occupancy timeline. One bar per frequency across the session, showing when
  each was active, so patterns such as shift changes and patrol intervals are
  visible. Open question is whether it goes in the report only or also as a
  live Timeline tab.
