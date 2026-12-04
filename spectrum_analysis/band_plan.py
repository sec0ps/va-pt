#!/usr/bin/env python3
# =============================================================================
# Location: band_plan.py
#
# Author: Keith Pachulski
# Company: Red Cell Security LLC
# Email: keith@redcellsecurity.org
# Website: www.redcellsecurity.org
#
# Copyright (c) 2026 Keith Pachulski. All rights reserved.
#
# License: MIT License
#
#   Permission is hereby granted, free of charge, to any person obtaining a
#   copy of this software and associated documentation files (the "Software"),
#   to deal in the Software without restriction, including without limitation
#   the rights to use, copy, modify, merge, publish, distribute, sublicense,
#   and/or sell copies of the Software, and to permit persons to whom the
#   Software is furnished to do so, subject to the following conditions:
#
#   The above copyright notice and this permission notice shall be included in
#   all copies or substantial portions of the Software.
#
#   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
#   IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
#   FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
#   AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
#   LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
#   FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
#   DEALINGS IN THE SOFTWARE.
#
# Purpose:
#   Frequency band plan, regional presets, and sweep planning. Converts bands into
#   tuner segments, selects a sample rate per band, and reports the resulting
#   revisit interval and shortest reliably detectable burst.
#
#   A single receiver observes one segment at a time, so anything transmitting
#   while the tuner is parked elsewhere is unobservable. Span traded against
#   revisit is the governing constraint of the whole analyzer, which is why
#   sweep_metrics() output is meant to be shown to the operator.
#
# DISCLAIMER:
#   This software is provided for lawful, authorized use only. The author and Red
#   Cell Security LLC accept no liability for any use of this software.
# =============================================================================

"""Regional band plan, segment planning, and sweep revisit metrics."""

import json
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# HackRF One hardware envelope.
HACKRF_MIN_HZ = 1_000_000
HACKRF_MAX_HZ = 6_000_000_000

# Sample rates the HackRF accepts cleanly. Lower rates buy finer resolution
# bandwidth at the cost of longer capture time for a fixed FFT size, so the
# planner picks the lowest rate that still covers a band in the fewest segments.
HACKRF_SAMPLE_RATES_HZ = (
    2_000_000,
    4_000_000,
    8_000_000,
    10_000_000,
    12_500_000,
    16_000_000,
    20_000_000,
)

# Fraction of the complex sample rate kept from each segment. The outer bins show
# filter skirt rather than true level, so they are discarded and segments are
# overlapped by the discarded amount.
#
# This value is set by hardware, not by preference. The MAX2837 baseband filter
# has discrete steps rather than a continuously variable bandwidth, and at the
# 20 MS/s maximum sample rate the widest step that still provides anti alias
# margin is 15 MHz. Three quarters is therefore the largest fraction that is
# actually inside the passband at the rate the analyzer uses for wide segments.
# Claiming more would place the outermost kept bins in the filter skirt, where
# they read low, and the detector would see a level step at every segment
# boundary.
USABLE_FRACTION = 0.75

# Tuner retune and PLL settle time. Measured empirically per host, this is a
# conservative default. Samples captured before settle completes contain a
# frequency sweep artifact and must be discarded.
DEFAULT_SETTLE_MS = 1.5

# Default FFT length and number of power spectrum averages per segment visit.
DEFAULT_FFT_SIZE = 4096
DEFAULT_AVERAGES = 4

# Number of consecutive segment visits a signal must be present for before the
# detector opens a burst event. In a swept analyzer, consecutive frames means
# consecutive revisits, not consecutive milliseconds, which is why this value
# multiplies into the minimum detectable burst duration.
DEFAULT_DETECT_DWELL_FRAMES = 3


@dataclass(frozen=True)
class ChannelBlock:
    """A run of evenly spaced, consecutively numbered channels inside a band.

    Most services are not one uniform raster. FRS interleaves three groups, and
    Australian UHF CB added forty channels between the original forty. A band
    therefore carries several blocks, each uniform on its own.
    """

    prefix: str
    first_hz: int
    spacing_hz: int
    count: int
    first_number: int = 1


@dataclass(frozen=True)
class Band:
    """A contiguous frequency range with the context needed to sweep it well."""

    name: str
    start_hz: int
    stop_hz: int
    channel_spacing_hz: Optional[int] = None
    antenna_note: str = ""
    note: str = ""
    # Named channels, where the service has a published numbering. Empty where it
    # does not, or where the numbering could not be stated with confidence.
    channels: Tuple[ChannelBlock, ...] = ()
    # Demodulation the listener needs for this band, AM, NBFM, or WFM. Empty
    # means derive it from the channel spacing.
    modulation: str = ""

    @property
    def width_hz(self) -> int:
        return self.stop_hz - self.start_hz

    @property
    def center_hz(self) -> int:
        return (self.start_hz + self.stop_hz) // 2


@dataclass(frozen=True)
class Preset:
    """A named collection of bands scoped to an operating region."""

    key: str
    name: str
    region: str
    description: str
    bands: Tuple[Band, ...]
    verify_locally: bool = False


@dataclass(frozen=True)
class Segment:
    """One tuner dwell position produced by the planner."""

    segment_id: int
    band_name: str
    center_hz: int
    sample_rate_hz: int
    usable_start_hz: int
    usable_stop_hz: int
    fft_size: int
    averages: int

    @property
    def rbw_hz(self) -> float:
        """Resolution bandwidth. Governs whether adjacent channels separate."""
        return self.sample_rate_hz / float(self.fft_size)

    @property
    def dwell_ms(self) -> float:
        """Settle time plus the acquisition time for all averaged FFTs."""
        acquire_ms = (self.fft_size * self.averages / float(self.sample_rate_hz)) * 1000.0
        return DEFAULT_SETTLE_MS + acquire_ms


@dataclass
class SweepMetrics:
    """Operator facing consequences of a given band selection."""

    segment_count: int
    total_span_hz: int
    revisit_ms: float
    min_reliable_burst_ms: float
    coarsest_rbw_hz: float
    warnings: List[str] = field(default_factory=list)


# -----------------------------------------------------------------------------
# Band definitions
#
# Channel spacing drives sample rate selection. Where a band carries narrowband
# FM voice on 12.5 or 25 kHz channels, the planner needs a resolution bandwidth
# well under the spacing or adjacent channels merge into one apparent signal.
# Where a band carries wideband digital traffic, coarse resolution is fine and
# the wider sample rate is preferred for fewer segments.
# -----------------------------------------------------------------------------

# FRS and GMRS numbering. Shared by the Region 2 handheld bands that adopt the
# same channel plan.
FRS_GMRS_CHANNELS = (ChannelBlock("FRS", 462_562_500, 25_000, 7, 1),
              ChannelBlock("FRS", 467_562_500, 25_000, 7, 8),
              ChannelBlock("FRS", 462_550_000, 25_000, 8, 15),
              ChannelBlock("GMRS rpt in", 467_550_000, 25_000, 8, 15))

# United States, ITU Region 2.
US_MURS = Band(
    "MURS", 151_800_000, 154_650_000, 12_500,
    "VHF whip, roughly 48 cm quarter wave",
    "Five license free VHF channels. Common on unlicensed handhelds.",
    channels=(ChannelBlock("MURS", 151_820_000, 60_000, 3, 1),
              ChannelBlock("MURS", 154_570_000, 30_000, 2, 4)),
)
US_FRS_GMRS = Band(
    "FRS / GMRS", 462_500_000, 467_750_000, 12_500,
    "UHF whip, roughly 16 cm quarter wave",
    "Consumer and licensed handheld traffic. Includes both the 462 and 467 groups.",
    channels=FRS_GMRS_CHANNELS,
)
US_LMR_VHF = Band(
    "LMR VHF", 150_000_000, 174_000_000, 12_500,
    "VHF whip",
    "Business, industrial, and public safety land mobile.",
)
US_LMR_UHF = Band(
    "LMR UHF", 450_000_000, 470_000_000, 12_500,
    "UHF whip",
    "Business and industrial land mobile, analog and DMR and P25.",
)
# Public safety allocations are split into their real sub bands rather than swept
# as one contiguous block. A single 769 to 806 block covers 37 MHz to reach the
# 12 MHz that actually carries public safety traffic, and every megahertz of the
# remainder lengthens the revisit interval for no return.
US_PS_700_BASE = Band(
    "Public safety 700 base", 769_000_000, 775_000_000, 12_500,
    "700 to 800 MHz whip",
    "Narrowband base station transmit. Repeater output side.",
)
US_PS_700_MOBILE = Band(
    "Public safety 700 mobile", 799_000_000, 805_000_000, 12_500,
    "700 to 800 MHz whip",
    "Narrowband mobile transmit, paired 30 MHz above the base segment.",
)
US_PS_800_MOBILE = Band(
    "Public safety 800 mobile", 806_000_000, 824_000_000, 25_000,
    "700 to 800 MHz whip",
    "Mobile and portable transmit, including the NPSPAC input segment.",
)
US_PS_800_BASE = Band(
    "Public safety 800 base", 851_000_000, 869_000_000, 25_000,
    "700 to 800 MHz whip",
    "Base and repeater transmit. The side an outside listener normally hears.",
)
US_HAM_2M = Band(
    "Amateur 2 m", 144_000_000, 148_000_000, 12_500,
    "VHF whip",
    "Region 2 amateur allocation. Repeater output and simplex.",
)
# The Region 2 allocation runs from 420, but repeater and simplex activity is
# concentrated in the top 10 MHz. Sweeping the full 30 MHz triples the revisit
# interval for this band to cover spectrum that is almost always empty. The full
# allocation remains reachable through a custom range.
US_HAM_70CM = Band(
    "Amateur 70 cm", 440_000_000, 450_000_000, 12_500,
    "UHF whip",
    "Repeater output and simplex portion of the Region 2 allocation.",
)
US_HAM_70CM_FULL = Band(
    "Amateur 70 cm full", 420_000_000, 450_000_000, 12_500,
    "UHF whip",
    "Entire Region 2 allocation including the weak signal and ATV segments.",
)
US_ISM_902 = Band(
    "ISM 902 to 928", 902_000_000, 928_000_000, 200_000,
    "900 MHz whip",
    "Frequency hopping telemetry, LoRa, utility metering, cordless.",
)
US_CB = Band(
    "CB 27 MHz", 26_950_000, 27_450_000, 10_000,
    "HF whip or long wire, expect poor sensitivity without preselection",
    "Below the practical HackRF sensitivity floor without a preamp.",
    modulation="AM",
)

# Europe, ITU Region 1.
EU_PMR446 = Band(
    "PMR446", 446_000_000, 446_200_000, 6_250,
    "UHF whip, roughly 16 cm quarter wave",
    "License free handheld voice, analog FM and dPMR and DMR Tier 1.",
    channels=(ChannelBlock("PMR", 446_006_250, 12_500, 16, 1),),
)
EU_LPD433 = Band(
    "LPD433", 433_050_000, 434_790_000, 25_000,
    "433 MHz whip",
    "Short range devices, remotes, telemetry, license free handhelds.",
    channels=(ChannelBlock("LPD", 433_075_000, 25_000, 69, 1),),
)
EU_SRD_868 = Band(
    "SRD 868", 863_000_000, 870_000_000, 200_000,
    "868 MHz whip",
    "Short range devices, LoRaWAN, alarms, metering.",
)
EU_TETRA_EMERGENCY = Band(
    "TETRA emergency 380 to 400", 380_000_000, 400_000_000, 25_000,
    "UHF whip",
    "Emergency service TETRA in most CEPT administrations.",
)
EU_TETRA_COMMERCIAL = Band(
    "TETRA commercial 410 to 430", 410_000_000, 430_000_000, 25_000,
    "UHF whip",
    "Commercial and utility TETRA.",
)
EU_LMR_UHF = Band(
    "LMR UHF 450 to 470", 450_000_000, 470_000_000, 12_500,
    "UHF whip",
    "Business land mobile. National sub allocations vary widely.",
)
EU_LMR_VHF = Band(
    "LMR VHF 165 to 175", 165_000_000, 175_000_000, 12_500,
    "VHF whip",
    "Business land mobile. National sub allocations vary widely.",
)
EU_HAM_2M = Band(
    "Amateur 2 m", 144_000_000, 146_000_000, 12_500,
    "VHF whip",
    "Region 1 amateur allocation, narrower than Region 2.",
)
EU_HAM_70CM = Band(
    "Amateur 70 cm", 430_000_000, 440_000_000, 12_500,
    "UHF whip",
    "Region 1 amateur allocation, narrower than Region 2.",
)

# South America, predominantly ITU Region 2 with significant national variation.
SA_HANDHELD_UHF = Band(
    "Handheld UHF 462 to 468", 462_000_000, 468_000_000, 12_500,
    "UHF whip",
    "Region 2 style consumer handheld allocation. Verify per country.",
    channels=FRS_GMRS_CHANNELS,
)
SA_LMR_VHF = Band(
    "LMR VHF 148 to 174", 148_000_000, 174_000_000, 12_500,
    "VHF whip",
    "Land mobile. Allocation split differs by administration.",
)
SA_LMR_UHF = Band(
    "LMR UHF 450 to 470", 450_000_000, 470_000_000, 12_500,
    "UHF whip",
    "Land mobile. Allocation split differs by administration.",
)
# Runs to 27.86 rather than stopping at 27.405, because Brazil authorises eighty
# channels where most administrations authorise forty.
SA_PX_27 = Band(
    "Citizen band 27 MHz", 26_960_000, 27_860_000, 10_000,
    "HF whip or long wire, expect poor sensitivity without preselection",
    "Widely used across the region. Brazil designates this the PX service.",
    modulation="AM",
)
TRUNK_800_MOBILE = Band(
    "Trunked 800 mobile", 806_000_000, 824_000_000, 25_000,
    "700 to 800 MHz whip",
    "Mobile transmit side of 800 MHz trunked systems.",
)
TRUNK_800_BASE = Band(
    "Trunked 800 base", 851_000_000, 869_000_000, 25_000,
    "700 to 800 MHz whip",
    "Base transmit side of 800 MHz trunked systems, the side normally heard.",
)

# Australia, ITU Region 3. Figures follow the ACMA band plan as understood when
# this was written and should be confirmed against the current class licences.
AU_UHF_CB = Band(
    "UHF CB 477", 476_400_000, 477_450_000, 12_500,
    "UHF whip, roughly 16 cm quarter wave",
    "Eighty channel citizen band. The default handheld service in Australia.",
    channels=(ChannelBlock("UHF CB", 476_425_000, 25_000, 40, 1),
              ChannelBlock("UHF CB", 476_437_500, 25_000, 40, 41)),
)
AU_CB_27 = Band(
    "CB 27 MHz", 26_960_000, 27_410_000, 10_000,
    "HF whip or long wire, expect poor sensitivity without preselection",
    "Forty channel HF citizen band.",
    modulation="AM",
)
AU_LMR_VHF = Band(
    "LMR VHF 148 to 174", 148_000_000, 174_000_000, 12_500,
    "VHF whip",
    "Land mobile and marine VHF.",
)
AU_LMR_UHF_LOW = Band(
    "LMR UHF 403 to 420", 403_000_000, 420_000_000, 12_500,
    "UHF whip",
    "Government and commercial land mobile, including state radio networks.",
)
AU_LMR_UHF_HIGH = Band(
    "LMR UHF 450 to 520", 450_000_000, 520_000_000, 12_500,
    "UHF whip",
    "Commercial land mobile. Contains the UHF CB allocation.",
)
AU_HAM_2M = Band(
    "Amateur 2 m", 144_000_000, 148_000_000, 12_500,
    "VHF whip",
    "Amateur 2 m allocation.",
)
AU_HAM_70CM = Band(
    "Amateur 70 cm", 430_000_000, 450_000_000, 12_500,
    "UHF whip",
    "Amateur 70 cm allocation.",
)
AU_LIPD_433 = Band(
    "LIPD 433", 433_050_000, 434_790_000, 25_000,
    "433 MHz whip",
    "Low interference potential devices, remotes and telemetry.",
)
AU_ISM_915 = Band(
    "ISM 915 to 928", 915_000_000, 928_000_000, 200_000,
    "900 MHz whip",
    "Narrower than the Region 2 band, which starts at 902.",
)

# Asia. There is no regional plan. Each band below is one national consumer or
# short range allocation, and every preset built from them is flagged for local
# verification. Channel numbering is given only where it could be stated with
# confidence.
CN_PUBLIC_409 = Band(
    "China public 409", 409_700_000, 410_000_000, 12_500,
    "UHF whip",
    "Licence free public walkie talkie service. Also used in Hong Kong.",
    channels=(ChannelBlock("CN public", 409_750_000, 12_500, 20, 1),),
)
JP_DCR_351 = Band(
    "Japan digital 351", 351_000_000, 351_400_000, 6_250,
    "UHF whip",
    "Registered digital simple radio. Digital voice, not demodulated by the listener.",
)
JP_SLP_422 = Band(
    "Japan low power 422", 421_500_000, 422_350_000, 12_500,
    "UHF whip",
    "Specified low power radio, simplex and the lower duplex half.",
)
JP_SLP_440 = Band(
    "Japan low power 440", 440_000_000, 440_400_000, 12_500,
    "UHF whip",
    "Specified low power radio, upper duplex half.",
)
KR_FRS_448 = Band(
    "Korea FRS 448", 448_700_000, 449_300_000, 12_500,
    "UHF whip",
    "Licence free family radio allocation.",
)
MY_PRS_477 = Band(
    "Malaysia PRS 477", 477_000_000, 478_000_000, 12_500,
    "UHF whip",
    "Personal radio service.",
)
TH_CB_245 = Band(
    "Thailand CB 245", 245_000_000, 247_000_000, 12_500,
    "VHF high whip, roughly 30 cm quarter wave",
    "Citizen band unique to Thailand, the red handhelds.",
    channels=(ChannelBlock("CB245", 245_000_000, 12_500, 160, 1),),
)
TW_FRS_467 = Band(
    "Taiwan FRS 467", 467_500_000, 467_700_000, 12_500,
    "UHF whip",
    "Licence free family radio allocation.",
    channels=(ChannelBlock("TW FRS", 467_512_500, 12_500, 14, 1),),
)
PH_SRRS_325 = Band(
    "Philippines SRRS 325", 325_000_000, 325_500_000, 12_500,
    "UHF whip",
    "Short range radio service.",
)
AS_HAM_2M = Band(
    "Amateur 2 m", 144_000_000, 148_000_000, 12_500,
    "VHF whip",
    "Region 3 amateur allocation. Japan stops at 146.",
)
AS_HAM_70CM = Band(
    "Amateur 70 cm", 430_000_000, 440_000_000, 12_500,
    "UHF whip",
    "Amateur 70 cm as allocated across most of the region.",
)
# Japanese FM broadcasting sits below the band used everywhere else, so the
# ordinary validation preset finds nothing there.
FM_BROADCAST_JP = Band(
    "FM broadcast Japan", 76_000_000, 99_000_000, 100_000,
    "VHF whip",
    "Japanese FM band including the wide FM extension.",
    modulation="WFM",
)
SA_HAM_2M = Band(
    "Amateur 2 m", 144_000_000, 148_000_000, 12_500,
    "VHF whip",
    "Region 2 amateur allocation.",
)
SA_HAM_70CM = Band(
    "Amateur 70 cm", 430_000_000, 440_000_000, 12_500,
    "UHF whip",
    "Most administrations in the region use the narrower 430 to 440 sub band.",
)
SA_ISM_915_LOWER = Band(
    "ISM 902 to 907.5", 902_000_000, 907_500_000, 200_000,
    "900 MHz whip",
    "Lower half of the Region 2 ISM band. Brazil reserves the middle for cellular.",
)
SA_ISM_915_UPPER = Band(
    "ISM 915 to 928", 915_000_000, 928_000_000, 200_000,
    "900 MHz whip",
    "Upper half of the Region 2 ISM band.",
)

# Tuning range of a typical dual band handheld transceiver, the class of radio
# that includes the widely deployed inexpensive Chinese models. This describes
# hardware rather than a regulatory allocation, which is why it is region
# independent. Sweeping it finds anything such a radio could be programmed to,
# without assuming which service the operator of that radio is using or whether
# they are licensed for it.
HANDHELD_TX_VHF = Band(
    "Handheld VHF 136 to 174", 136_000_000, 174_000_000, 12_500,
    "VHF whip, roughly 48 cm quarter wave",
    "Lower limit of common dual band handheld coverage through the top of VHF land mobile.",
)
HANDHELD_TX_UHF = Band(
    "Handheld UHF 400 to 520", 400_000_000, 520_000_000, 12_500,
    "UHF whip, roughly 16 cm quarter wave",
    "Full UHF span of common dual band handhelds, spanning amateur, business, and land mobile.",
)

# Region independent bands.
ISM_2G4 = Band(
    "ISM 2.4 GHz", 2_400_000_000, 2_483_500_000, 1_000_000,
    "2.4 GHz stub or patch, a VHF whip is effectively deaf here",
    "WiFi, Bluetooth, drone control and video, proprietary hopping links.",
)
WIFI_5G = Band(
    "WiFi 5 GHz", 5_150_000_000, 5_875_000_000, 5_000_000,
    "5 GHz stub or patch",
    "Wide channels. Coarse resolution bandwidth is appropriate here.",
)
FM_BROADCAST = Band(
    "FM broadcast", 88_000_000, 108_000_000, 200_000,
    "VHF whip",
    "Strong reliable carriers. Preferred known good source for validation.",
    modulation="WFM",
)
AIRBAND = Band(
    "Airband AM", 108_000_000, 137_000_000, 25_000,
    "VHF whip",
    "AM voice, bursty by nature, useful as a natural burst test source.",
    modulation="AM",
)
ADSB = Band(
    "ADS-B 1090", 1_089_000_000, 1_091_000_000, 1_000_000,
    "1090 MHz whip or collinear",
    "Dense short pulses. Stresses the detector at the fast end.",
)
SURVEY_VHF_UHF = Band(
    "Survey 30 to 1000", 30_000_000, 1_000_000_000, None,
    "No single antenna covers this span, expect level to reflect antenna mismatch",
    "Discovery sweep. Finds persistent occupancy, will miss short bursts.",
)
FULL_DEVICE = Band(
    "Full device range", HACKRF_MIN_HZ, HACKRF_MAX_HZ, None,
    "No single antenna covers this span, expect level to reflect antenna mismatch",
    "Maximum span. Revisit interval makes burst detection unreliable.",
)


PRESETS: Dict[str, Preset] = {}


def _register(preset: Preset) -> Preset:
    PRESETS[preset.key] = preset
    return preset


DEFAULT_PRESET_KEY = "us_handheld"

_register(Preset(
    "us_handheld", "US Handheld", "US",
    "Default. MURS plus FRS and GMRS. Two segments, fastest revisit of any preset.",
    (US_MURS, US_FRS_GMRS),
))
_register(Preset(
    "us_handheld_wide", "US Handheld Wide", "US",
    "Handheld allocations plus the surrounding business land mobile bands.",
    (US_LMR_VHF, US_LMR_UHF),
))
_register(Preset(
    "us_public_safety", "US Public Safety", "US",
    "700 and 800 MHz public safety, split into base and mobile sub bands.",
    (US_PS_700_BASE, US_PS_700_MOBILE, US_PS_800_MOBILE, US_PS_800_BASE),
))
_register(Preset(
    "us_amateur", "US Amateur", "US",
    "Region 2 amateur 2 m and 70 cm allocations.",
    (US_HAM_2M, US_HAM_70CM),
))
_register(Preset(
    "us_ism", "US ISM 902 to 928", "US",
    "Sub gigahertz unlicensed. Telemetry, LoRa, metering, cordless.",
    (US_ISM_902,),
))
_register(Preset(
    "us_full_lmr", "US Land Mobile Full", "US",
    "VHF and UHF land mobile plus the public safety sub bands.",
    (US_LMR_VHF, US_LMR_UHF, US_PS_700_BASE, US_PS_700_MOBILE,
     US_PS_800_MOBILE, US_PS_800_BASE),
))

_register(Preset(
    "eu_handheld", "EU Handheld", "EU",
    "PMR446 plus LPD433. The Region 1 equivalent of the US handheld default.",
    (EU_PMR446, EU_LPD433),
))
_register(Preset(
    "eu_handheld_wide", "EU Handheld Wide", "EU",
    "License free handheld plus business land mobile. National splits vary.",
    (EU_PMR446, EU_LPD433, EU_LMR_VHF, EU_LMR_UHF),
    verify_locally=True,
))
_register(Preset(
    "eu_tetra", "EU TETRA", "EU",
    "Emergency and commercial TETRA allocations.",
    (EU_TETRA_EMERGENCY, EU_TETRA_COMMERCIAL),
    verify_locally=True,
))
_register(Preset(
    "eu_amateur", "EU Amateur", "EU",
    "Region 1 amateur 2 m and 70 cm allocations.",
    (EU_HAM_2M, EU_HAM_70CM),
))
_register(Preset(
    "eu_ism", "EU ISM and Unlicensed", "EU",
    "433 and 868 short range device bands. Both reachable on one UHF antenna.",
    (EU_LPD433, EU_SRD_868),
))

_register(Preset(
    "us_cb", "US CB 27 MHz", "US",
    "Forty channel citizen band. Needs an HF antenna, a UHF whip hears nothing here.",
    (US_CB,),
))

# Citizen band is its own preset rather than part of the handheld one. It sits
# seventeen times lower in frequency than the UHF handheld band and no single
# antenna serves both.
_register(Preset(
    "sa_handheld", "South America Handheld", "SA",
    "Region 2 style handheld UHF on the FRS and GMRS channel plan. Verify per country.",
    (SA_HANDHELD_UHF,),
    verify_locally=True,
))
_register(Preset(
    "sa_cb", "South America CB 27 MHz", "SA",
    "Citizen band including the Brazilian eighty channel plan. Needs an HF antenna.",
    (SA_PX_27,),
    verify_locally=True,
))
_register(Preset(
    "sa_trunked", "South America Trunked 800", "SA",
    "800 MHz trunked systems, mobile and base sides.",
    (TRUNK_800_MOBILE, TRUNK_800_BASE),
    verify_locally=True,
))
_register(Preset(
    "sa_handheld_wide", "South America Handheld Wide", "SA",
    "Handheld UHF plus VHF and UHF land mobile.",
    (SA_LMR_VHF, SA_LMR_UHF),
    verify_locally=True,
))
_register(Preset(
    "sa_amateur", "South America Amateur", "SA",
    "Region 2 amateur 2 m with the 430 to 440 sub band used regionally.",
    (SA_HAM_2M, SA_HAM_70CM),
))
_register(Preset(
    "sa_ism", "South America ISM", "SA",
    "Split 900 MHz ISM allocation, reflecting the Brazilian cellular carve out.",
    (SA_ISM_915_LOWER, SA_ISM_915_UPPER),
    verify_locally=True,
))

_register(Preset(
    "au_handheld", "Australia Handheld", "AU",
    "UHF CB, all eighty channels. One segment, fastest revisit available.",
    (AU_UHF_CB,),
))
_register(Preset(
    "au_land_mobile", "Australia Land Mobile", "AU",
    "VHF and UHF land mobile including the government networks near 400 MHz.",
    (AU_LMR_VHF, AU_LMR_UHF_LOW, AU_LMR_UHF_HIGH),
    verify_locally=True,
))
_register(Preset(
    "au_amateur", "Australia Amateur", "AU",
    "Amateur 2 m and 70 cm allocations.",
    (AU_HAM_2M, AU_HAM_70CM),
))
_register(Preset(
    "au_ism", "Australia ISM and LIPD", "AU",
    "433 MHz devices and the 915 to 928 band.",
    (AU_LIPD_433, AU_ISM_915),
))
_register(Preset(
    "au_cb27", "Australia CB 27 MHz", "AU",
    "HF citizen band. Needs an HF antenna.",
    (AU_CB_27,),
))

_register(Preset(
    "as_handheld", "Asia Handheld, All Countries", "AS",
    "Every national consumer handheld allocation listed below in one sweep. "
    "Use on arrival, then narrow to the country preset.",
    (TH_CB_245, PH_SRRS_325, JP_DCR_351, CN_PUBLIC_409, JP_SLP_422, JP_SLP_440,
     EU_PMR446, KR_FRS_448, TW_FRS_467, MY_PRS_477),
    verify_locally=True,
))
_register(Preset(
    "cn_handheld", "China and Hong Kong Handheld", "AS",
    "409 MHz public walkie talkie service.",
    (CN_PUBLIC_409,),
    verify_locally=True,
))
_register(Preset(
    "jp_handheld", "Japan Handheld", "AS",
    "351 MHz digital simple radio and 422 and 440 MHz specified low power.",
    (JP_DCR_351, JP_SLP_422, JP_SLP_440),
    verify_locally=True,
))
_register(Preset(
    "kr_handheld", "South Korea Handheld", "AS",
    "448 MHz family radio allocation.",
    (KR_FRS_448,),
    verify_locally=True,
))
_register(Preset(
    "my_handheld", "Malaysia Handheld", "AS",
    "477 MHz personal radio service plus PMR446.",
    (EU_PMR446, MY_PRS_477),
    verify_locally=True,
))
_register(Preset(
    "th_handheld", "Thailand Handheld", "AS",
    "245 MHz citizen band.",
    (TH_CB_245,),
    verify_locally=True,
))
_register(Preset(
    "tw_handheld", "Taiwan Handheld", "AS",
    "467 MHz family radio allocation.",
    (TW_FRS_467,),
    verify_locally=True,
))
_register(Preset(
    "ph_handheld", "Philippines Handheld", "AS",
    "325 MHz short range radio service.",
    (PH_SRRS_325,),
    verify_locally=True,
))
_register(Preset(
    "pmr446_asia", "India and Singapore Handheld", "AS",
    "PMR446, adopted licence free in India, Singapore, and others.",
    (EU_PMR446,),
    verify_locally=True,
))
_register(Preset(
    "as_trunked", "Asia Trunked", "AS",
    "TETRA at 380 to 430 and 800 MHz trunking, both widely deployed in the region.",
    (EU_TETRA_EMERGENCY, EU_TETRA_COMMERCIAL, TRUNK_800_MOBILE, TRUNK_800_BASE),
    verify_locally=True,
))
_register(Preset(
    "as_amateur", "Asia Amateur", "AS",
    "Amateur 2 m and 70 cm. Japan uses 144 to 146 only.",
    (AS_HAM_2M, AS_HAM_70CM),
    verify_locally=True,
))
_register(Preset(
    "validation_fm_jp", "Validation, FM Broadcast Japan", "AS",
    "Japanese FM band, 76 to 99 MHz. Use this for calibration in Japan.",
    (FM_BROADCAST_JP,),
))

_register(Preset(
    "handheld_radio", "Handheld Radio Tuning Range", "GLOBAL",
    "136 to 174 and 400 to 520 MHz, the coverage of a typical dual band handheld. "
    "Finds anything such a radio could be programmed to, in any region.",
    (HANDHELD_TX_VHF, HANDHELD_TX_UHF),
))
_register(Preset(
    "handheld_radio_uhf", "Handheld Radio, UHF only", "GLOBAL",
    "400 to 520 MHz only. Half the revisit interval of the full range when the "
    "activity of interest is known to be UHF.",
    (HANDHELD_TX_UHF,),
))
_register(Preset(
    "us_amateur_70cm_full", "US Amateur 70 cm Full", "US",
    "Entire 420 to 450 allocation rather than the active top segment.",
    (US_HAM_70CM_FULL,),
))
_register(Preset(
    "wifi_24", "WiFi and Bluetooth 2.4 GHz", "GLOBAL",
    "2.4 GHz ISM only. Requires a 2.4 GHz antenna.",
    (ISM_2G4,),
))
_register(Preset(
    "wifi_5", "WiFi 5 GHz", "GLOBAL",
    "5 GHz unlicensed. Requires a 5 GHz antenna.",
    (WIFI_5G,),
))
_register(Preset(
    "validation_fm", "Validation, FM Broadcast", "GLOBAL",
    "Known good strong carriers. Use to confirm the capture and display chain.",
    (FM_BROADCAST,),
))
_register(Preset(
    "validation_airband", "Validation, Airband", "GLOBAL",
    "Naturally bursty AM voice. Use to confirm the burst detector fires.",
    (AIRBAND,),
))
_register(Preset(
    "validation_adsb", "Validation, ADS-B", "GLOBAL",
    "Dense short pulses. Stresses the detector at the fast end.",
    (ADSB,),
))
_register(Preset(
    "survey_vhf_uhf", "Survey 30 to 1000 MHz", "GLOBAL",
    "Discovery sweep. Finds persistent occupancy, will miss short bursts.",
    (SURVEY_VHF_UHF,),
))
_register(Preset(
    "full_device", "Full Device Range", "GLOBAL",
    "1 MHz to 6 GHz. Revisit interval makes burst detection unreliable.",
    (FULL_DEVICE,),
))


# Region codes in display order, with the name shown to the operator. This is the
# single list both the planner and the interface read, so adding a region here is
# the whole of the change. USER holds presets loaded from the operator's own file.
REGIONS: Dict[str, str] = {
    "US": "United States",
    "EU": "Europe",
    "AU": "Australia",
    "AS": "Asia",
    "SA": "South America",
    "GLOBAL": "Global",
    "USER": "User defined",
}


def list_regions() -> List[Tuple[str, str]]:
    """Regions that currently hold at least one preset, as (code, name)."""
    present = {p.region for p in PRESETS.values()}
    ordered = [(code, name) for code, name in REGIONS.items() if code in present]
    ordered += sorted((code, code) for code in present if code not in REGIONS)
    return ordered


def list_presets(region: Optional[str] = None) -> List[Preset]:
    """Return presets, optionally filtered to one region, ordered for the UI."""
    items = list(PRESETS.values())
    if region is not None:
        wanted = region.upper()
        items = [p for p in items if p.region == wanted]
    order = {code: index for index, code in enumerate(REGIONS)}
    return sorted(items, key=lambda p: (order.get(p.region, len(order)), p.name))


def channel_name(hz: float, bands) -> str:
    """Name the published channel nearest a frequency, or return an empty string.

    The nearest channel across every block is taken rather than the first that
    matches, because interleaved blocks sit closer together than the tolerance
    of either one. A frequency further than four tenths of the spacing from any
    channel is left unnamed, since at half the spacing the choice between two
    neighbours is a coin toss.
    """
    best = ""
    best_distance = None
    for band in bands:
        if not band.start_hz <= hz <= band.stop_hz:
            continue
        for block in band.channels:
            index = int(round((hz - block.first_hz) / float(block.spacing_hz)))
            if not 0 <= index < block.count:
                continue
            distance = abs(hz - (block.first_hz + index * block.spacing_hz))
            if distance > block.spacing_hz * 0.4:
                continue
            if best_distance is None or distance < best_distance:
                best_distance = distance
                best = "{0} {1}".format(block.prefix, block.first_number + index)
    return best


def expected_modulation(band: Band) -> str:
    """Demodulation a listener needs on a band, in the names the PortaPack reports."""
    if band.modulation:
        return band.modulation
    if band.channel_spacing_hz is not None and band.channel_spacing_hz <= 25_000:
        return "NBFM"
    return ""


def load_user_presets(path: str) -> int:
    """Register presets from an operator maintained JSON file.

    This is what lets a team in country add a local allocation without a code
    change. Frequencies are given in megahertz and spacings in kilohertz, the
    units a regulator table is written in. A user preset may reuse the key of a
    built in one, in which case it replaces it. Returns the number registered and
    raises ValueError naming the offending entry when the file is malformed.
    """
    with open(path, "r", encoding="utf-8") as handle:
        document = json.load(handle)

    count = 0
    for entry in document.get("presets", []):
        key = str(entry.get("key", "")).strip()
        try:
            if not key:
                raise ValueError("missing key")
            bands = []
            for item in entry["bands"]:
                spacing = item.get("spacing_khz")
                band = Band(
                    name=str(item["name"]),
                    start_hz=int(round(float(item["start_mhz"]) * 1e6)),
                    stop_hz=int(round(float(item["stop_mhz"]) * 1e6)),
                    channel_spacing_hz=int(round(float(spacing) * 1e3)) if spacing else None,
                    antenna_note=str(item.get("antenna", "")),
                    note=str(item.get("note", "")),
                    channels=tuple(
                        ChannelBlock(
                            prefix=str(block["prefix"]),
                            first_hz=int(round(float(block["first_mhz"]) * 1e6)),
                            spacing_hz=int(round(float(block["spacing_khz"]) * 1e3)),
                            count=int(block["count"]),
                            first_number=int(block.get("first_number", 1)),
                        )
                        for block in item.get("channels", [])
                    ),
                    modulation=str(item.get("modulation", "")).upper(),
                )
                validate_range(band.start_hz, band.stop_hz)
                bands.append(band)
            if not bands:
                raise ValueError("no bands")
            _register(Preset(
                key=key,
                name=str(entry.get("name", key)),
                region=str(entry.get("region", "USER")).upper(),
                description=str(entry.get("description", "")),
                bands=tuple(bands),
                verify_locally=bool(entry.get("verify_locally", False)),
            ))
            count += 1
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("user preset '{0}' in {1} is invalid: {2}".format(
                key or "?", path, exc))
    return count


def get_preset(key: str) -> Preset:
    """Look up a preset by key, raising a clear error for an unknown key."""
    try:
        return PRESETS[key]
    except KeyError:
        raise KeyError(
            "unknown preset '{0}', known keys are {1}".format(
                key, ", ".join(sorted(PRESETS))
            )
        )


def validate_range(start_hz: int, stop_hz: int) -> None:
    """Reject ranges the hardware cannot tune before any device work happens."""
    if stop_hz <= start_hz:
        raise ValueError("stop frequency must exceed start frequency")
    if start_hz < HACKRF_MIN_HZ:
        raise ValueError(
            "start {0} Hz is below the HackRF lower limit of {1} Hz".format(
                start_hz, HACKRF_MIN_HZ
            )
        )
    if stop_hz > HACKRF_MAX_HZ:
        raise ValueError(
            "stop {0} Hz is above the HackRF upper limit of {1} Hz".format(
                stop_hz, HACKRF_MAX_HZ
            )
        )


def choose_sample_rate(band: Band, fft_size: int = DEFAULT_FFT_SIZE) -> int:
    """Pick the sample rate that covers a band in fewest segments, then finest.

    Two competing goals. A higher sample rate covers more spectrum per dwell and
    therefore needs fewer segments, which shortens the revisit interval. A lower
    sample rate produces a finer resolution bandwidth for a fixed FFT size, which
    is what separates adjacent narrowband channels. Segment count wins first
    because a missed burst cannot be recovered by better resolution, then among
    rates that tie on segment count the lowest is taken for the best resolution.
    Where the winning rate is too coarse for the channel spacing, sweep_metrics
    says so rather than this function trading revisit time away silently.
    """
    def segments_needed(rate: int) -> int:
        return max(1, -(-band.width_hz // int(rate * USABLE_FRACTION)))

    return min(HACKRF_SAMPLE_RATES_HZ, key=lambda rate: (segments_needed(rate), rate))


def plan_segments(
    bands: List[Band],
    fft_size: int = DEFAULT_FFT_SIZE,
    averages: int = DEFAULT_AVERAGES,
) -> List[Segment]:
    """Expand a list of bands into the ordered tuner positions the sweeper walks.

    Segments are laid out so that their usable portions abut without gaps. The
    tuner center is offset from the usable window center by nothing, because the
    discarded filter skirt is symmetric, but the step between centers is the
    usable width rather than the full sample rate. That overlap is what prevents
    a signal sitting on a segment boundary from being attenuated by the filter
    skirt in both neighbouring segments and therefore missed in both.
    """
    segments: List[Segment] = []
    segment_id = 0
    for band in bands:
        validate_range(band.start_hz, band.stop_hz)
        rate = choose_sample_rate(band, fft_size)
        usable_width = int(rate * USABLE_FRACTION)
        cursor = band.start_hz
        while cursor < band.stop_hz:
            usable_stop = min(cursor + usable_width, band.stop_hz)
            center = (cursor + usable_stop) // 2
            # Clamp the tuner center so that the full sample rate window stays
            # inside the hardware range even when the usable window sits at the
            # very edge of the band.
            half_rate = rate // 2
            center = max(HACKRF_MIN_HZ + half_rate, min(center, HACKRF_MAX_HZ - half_rate))
            segments.append(Segment(
                segment_id=segment_id,
                band_name=band.name,
                center_hz=center,
                sample_rate_hz=rate,
                usable_start_hz=cursor,
                usable_stop_hz=usable_stop,
                fft_size=fft_size,
                averages=averages,
            ))
            segment_id += 1
            cursor = usable_stop
    return segments


def sweep_metrics(
    segments: List[Segment],
    detect_dwell_frames: int = DEFAULT_DETECT_DWELL_FRAMES,
) -> SweepMetrics:
    """Compute what a given segment plan can and cannot actually observe.

    Revisit interval is the sum of every segment dwell, since the sweeper returns
    to a given segment only after walking all the others. The minimum reliably
    detectable burst is longer still, because the detector requires a signal to
    be present on several consecutive visits before it opens an event. A burst
    shorter than that either never coincides with a visit, or coincides with too
    few visits to clear the dwell requirement.
    """
    if not segments:
        raise ValueError("segment plan is empty, no bands selected")

    revisit_ms = sum(seg.dwell_ms for seg in segments)
    total_span = sum(seg.usable_stop_hz - seg.usable_start_hz for seg in segments)
    coarsest_rbw = max(seg.rbw_hz for seg in segments)
    min_burst_ms = revisit_ms * detect_dwell_frames

    warnings: List[str] = []
    if revisit_ms > 500.0:
        warnings.append(
            "Revisit interval is {0:.0f} ms. Short transmissions will be missed. "
            "Treat this as a discovery survey, not burst capture.".format(revisit_ms)
        )
    if min_burst_ms > 2000.0:
        warnings.append(
            "Shortest reliably detected burst is about {0:.1f} s. Handheld voice "
            "traffic will be missed. Narrow the span to catch it.".format(min_burst_ms / 1000.0)
        )
    band_names = {seg.band_name for seg in segments}
    centers = [seg.center_hz for seg in segments]
    if centers and (max(centers) / float(min(centers))) > 4.0:
        warnings.append(
            "Selected bands span more than two octaves. No single antenna covers "
            "this range, so level differences between bands reflect antenna "
            "mismatch rather than signal strength. Compare within a band only."
        )
    if len(band_names) > 1 and coarsest_rbw > 5000.0:
        warnings.append(
            "Coarsest resolution bandwidth is {0:.0f} Hz. Narrowband channels "
            "spaced 12.5 kHz apart may not separate.".format(coarsest_rbw)
        )

    return SweepMetrics(
        segment_count=len(segments),
        total_span_hz=total_span,
        revisit_ms=revisit_ms,
        min_reliable_burst_ms=min_burst_ms,
        coarsest_rbw_hz=coarsest_rbw,
        warnings=warnings,
    )


def plan_from_preset(
    key: str,
    fft_size: int = DEFAULT_FFT_SIZE,
    averages: int = DEFAULT_AVERAGES,
) -> Tuple[List[Segment], SweepMetrics]:
    """Convenience path from a preset key to segments plus operator metrics."""
    preset = get_preset(key)
    segments = plan_segments(list(preset.bands), fft_size, averages)
    metrics = sweep_metrics(segments)
    if preset.verify_locally:
        metrics.warnings.append(
            "Allocations for this preset vary by national administration. Verify "
            "against the regulator table for the operating country."
        )
    return segments, metrics


def plan_from_custom_range(
    start_hz: int,
    stop_hz: int,
    channel_spacing_hz: Optional[int] = None,
    fft_size: int = DEFAULT_FFT_SIZE,
    averages: int = DEFAULT_AVERAGES,
) -> Tuple[List[Segment], SweepMetrics]:
    """Build a plan from an operator entered range rather than a preset."""
    validate_range(start_hz, stop_hz)
    band = Band("Custom", start_hz, stop_hz, channel_spacing_hz)
    segments = plan_segments([band], fft_size, averages)
    return segments, sweep_metrics(segments)


if __name__ == "__main__":
    # Self check. Prints the operator facing consequences of every preset so the
    # revisit math can be sanity checked without hardware attached.
    header = "{0:<34} {1:>5} {2:>11} {3:>10} {4:>11}".format(
        "Preset", "Segs", "Span", "Revisit", "Min burst"
    )
    print(header)
    print("-" * len(header))
    for preset in list_presets():
        try:
            segs, met = plan_from_preset(preset.key)
        except ValueError as exc:
            print("{0:<34} error {1}".format(preset.name, exc))
            continue
        print("{0:<34} {1:>5} {2:>9.1f} M {3:>8.0f} ms {4:>9.0f} ms".format(
            preset.name,
            met.segment_count,
            met.total_span_hz / 1e6,
            met.revisit_ms,
            met.min_reliable_burst_ms,
        ))
