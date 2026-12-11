"""Generate the martes synthetic seed paper as a PDF.

The document is authored, not fetched. It is deliberately written so the martes
parser's line-based sentence model sees one sentence per visual line: every
sentence is checked against the parser's own splitter and against the rendered
text width before it is drawn. That keeps the claim surface intact downstream
(``martes.parse.worker`` emits one span per extracted line).

Run with the project venv:

    martes/.venv/bin/python -I evidence/seed/make_seed_paper.py

Output: ``martes_seed_paper.pdf`` beside this script, plus a count report on
stdout. No network, no model, no product code is imported.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
import sys
import zlib
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Final

import pymupdf

RUN_ID: Final = "2026-12-05_martes-m3-paper-graph"
DOC_ID: Final = "martes.synthetic.seed.1"
AUTHORED_DATE: Final = "2026-12-08"

TITLE: Final = "Coating Effects in Five Lithium-Ion Cathode Chemistries"
SUBTITLE: Final = "A synthetic benchmark dataset for pipeline validation"
AUTHOR: Final = "Martes Synthetic Benchmark Group (synthetic author collective)"
BANNER: Final = (
    "Synthetic document authored for pipeline validation - not a published work, "
    "not peer reviewed, no DOI."
)

# Page geometry, points (A4).
PAGE_W: Final = 595.28
PAGE_H: Final = 841.89
MARGIN_L: Final = 62.5
MARGIN_R: Final = 62.5
MARGIN_T: Final = 58.0
MARGIN_B: Final = 62.0
CONTENT_W: Final = PAGE_W - MARGIN_L - MARGIN_R
BODY_SIZE: Final = 9.4
BODY_LEAD: Final = 12.4
PARA_GAP: Final = 5.6

BODY_FONT: Final = "tiro"   # Times-Roman
BOLD_FONT: Final = "tibo"   # Times-Bold
ITAL_FONT: Final = "tiit"   # Times-Italic

# The scanned page is authored at a fixed position so the parser's page class is a
# construction fact, not a by-product of flow: 38 characters is below MIN_TEXT_CHARS (40),
# so a page whose only text is this line and whose area is one image classifies ``scanned``.
SCANNED_PAGE: Final = 12
SCANNED_LINE: Final = "Retention: 91.2 88.7 84.1 (100 cycles)"
assert len(SCANNED_LINE) == 38, len(SCANNED_LINE)
CONTENT_PAGES: Final = SCANNED_PAGE - 1
FIGURE_HEIGHT: Final = 190.0

# One spelling of a DOI-shaped value. The generator refuses to emit one, the seed test
# scans the same pattern, and S64's admission scan refuses it a third time. This is why
# the seed carries none: a self-authored document must never look like a citable DOI.
DOI_SHAPED: Final = re.compile(r"10\.\d{4,9}/\S+")

PROVENANCE_LINES: Final = (
    "Synthetic document authored for pipeline validation - not a published work, "
    "not peer reviewed, no DOI.",
    f"Authoring run: {RUN_ID}.",
    f"Generated: {AUTHORED_DATE} by evidence/seed/make_seed_paper.py.",
    f"Document label: {DOC_ID}.",
    "This document carries no DOI and no DOI-shaped identifier.",
    "All numbers below are authored for this document and describe no real sample.",
)

ABSTRACT: Final = (
    "This document reports a controlled benchmark of five lithium-ion cathode chemistries.",
    "The materials are NMC811, NCA, LFP, LMO and a lithium-rich layered oxide designated LMR.",
    "Each material was tested as an uncoated baseline and with a 1.0 weight percent Li3PO4 coating.",
    "The coated NMC811 electrode delivered 206 mAh/g at 0.1C and retained 91.2 percent after 100 cycles.",
    "Its uncoated control retained only 78.4 percent under the same conditions.",
    "The coated LMR electrode delivered the highest specific capacity, 259 mAh/g, at the lowest first-cycle efficiency.",
    "Measured ionic conductivities ranged from 3.5e-9 S/cm for LFP to 1.8e-7 S/cm for NMC811.",
    "The coating raised capacity retention for every chemistry, by 3.2 points for LFP and 15.6 points for LMR.",
    "We state plainly that this is a synthetic document written for pipeline validation.",
)

SECTIONS: Final = (
    ("h1", "1 Introduction"),
    ("p", (
        "Cathode chemistry sets the energy, the rate capability and the cost of a lithium-ion cell.",
        "Five families dominate both the literature and commercial production.",
        "They are nickel-rich layered oxides, aluminium-stabilised nickel cobalt oxide and olivine iron phosphate.",
        "The remaining two are spinel manganese oxide and lithium-rich layered oxide.",
        "Each family trades one property against another, and the trade is rarely stated in one place.",
        "A benchmark that measures the same five properties on the same equipment makes the trade visible.",
        "This document is that benchmark, written for a pipeline validation exercise rather than for the literature.",
    )),
    ("p", (
        "Nickel-rich layered oxides such as NMC811 offer high specific capacity and a high average voltage.",
        "Their weakness is structural and interfacial degradation during extended cycling.",
        "Aluminium-stabilised NCA behaves similarly and is widely used in cylindrical cells.",
        "Olivine LiFePO4 offers excellent cycle life and thermal stability at a lower voltage.",
        "Spinel LiMn2O4 offers a high voltage and cheap manganese, but manganese dissolution limits its life.",
        "Lithium-rich layered oxides offer the highest specific capacity of the five families.",
        "They also show the largest first-cycle irreversible loss and voltage fade.",
    )),
    ("p", (
        "Surface coating is the most common mitigation for cathode interfacial degradation.",
        "A thin oxide or phosphate layer can scavenge hydrogen fluoride and limit transition-metal dissolution.",
        "Reported coatings include Al2O3, ZrO2, LiAlO2, Li3PO4 and various phosphates.",
        "Reported improvements in capacity retention range from a few points to more than twenty.",
        "Comparisons across studies are difficult because loadings, electrolytes and cutoffs differ.",
        "This benchmark fixes those variables and applies one coating by one procedure.",
    )),
    ("p", (
        "We measure five properties for each material and each coating state.",
        "The properties are specific capacity in mAh/g, average voltage in V and ionic conductivity in S/cm.",
        "The last two are electronic conductivity in S/cm and density in g/cm3.",
        "We also measure capacity retention over 100 cycles and rate capability at 5C.",
        "Transition-metal dissolution after cycling is measured by inductively coupled plasma optical emission spectrometry.",
        "Phase purity and lattice parameters are measured by X-ray diffraction with Rietveld refinement.",
        "Particle morphology and coating thickness are measured by scanning and transmission electron microscopy.",
    )),
    ("p", (
        "The document has four purposes.",
        "First, it supplies a complete and internally consistent data set for the five target properties.",
        "Second, it exposes every numeric claim in ordinary scholarly prose as well as in a table.",
        "Third, it records its own provenance so a reader can tell exactly what it is.",
        "Fourth, it gives a text-extraction and claim-extraction pipeline a realistic document to process.",
        "Every number in this document was chosen by the authors and describes a synthetic sample.",
    )),
    ("p", (
        "The remainder of the document is organised as follows.",
        "Section 2 describes materials, coating, electrode fabrication, cell assembly and measurement.",
        "Section 3 reports phase purity, capacity, voltage, transport, density, retention and rate capability.",
        "Section 4 discusses the trade-offs and the mechanism of the coating.",
        "Section 5 states the conclusions, and Section 6 records data availability and provenance.",
        "Appendix A gives a data dictionary for the three result tables.",
    )),

    ("h1", "2 Methods"),
    ("h2", "2.1 Materials and powder characterisation"),
    ("p", (
        "NMC811 powder was obtained as LiNi0.8Mn0.1Co0.1O2 with a stated nickel fraction of 0.80.",
        "NCA powder was obtained as LiNi0.8Co0.15Al0.05O2.",
        "LFP powder was obtained as carbon-coated LiFePO4 with 4 weight percent in-situ carbon.",
        "LMO powder was obtained as spinel LiMn2O4.",
        "LMR powder was obtained as Li1.2Mn0.54Ni0.13Co0.13O2.",
        "All powders were stored in an argon glovebox below 10 ppm water and 10 ppm oxygen.",
    )),
    ("p", (
        "Powder X-ray diffraction used Cu K-alpha radiation at 40 kV and 40 mA.",
        "Patterns were collected from 10 to 80 degrees two-theta with a step of 0.02 degrees.",
        "Rietveld refinement used a pseudo-Voigt peak shape and fixed atomic occupancies.",
        "The weighted-profile R factor was 6.8 percent for NMC811 and 7.1 percent for NCA.",
        "It was 5.9 percent for LFP, 6.4 percent for LMO and 8.2 percent for LMR.",
        "No secondary phase above 1 weight percent was detected in any pattern.",
    )),
    ("p", (
        "The hexagonal lattice parameter a was 2.872 A for NMC811 and c was 14.21 A.",
        "For NCA the values were a equal to 2.868 A and c equal to 14.19 A.",
        "The olivine LFP refined in Pnma with a equal to 10.33 A, b equal to 6.01 A and c equal to 4.69 A.",
        "The spinel LMO refined in Fd-3m with a equal to 8.24 A.",
        "The layered LMR refined with a equal to 2.861 A and c equal to 14.26 A.",
        "Lattice constants are quoted in angstrom throughout this document.",
    )),
    ("p", (
        "Particle size distributions were measured by laser diffraction in isopropanol.",
        "The median diameter D50 was 9.8 micrometres for NMC811 and 11.2 micrometres for NCA.",
        "LFP showed a 1.4 micrometre primary size and a 6.0 micrometre agglomerate size.",
        "LMO showed 8.5 micrometres and LMR showed 12.4 micrometres.",
        "Scanning electron microscopy confirmed the stated morphologies for all five powders.",
        "No milling or classification was applied before electrode fabrication.",
    )),

    ("h2", "2.2 Coating procedure"),
    ("p", (
        "The coating was amorphous lithium phosphate applied by a wet-chemical route.",
        "Lithium dihydrogen phosphate and phosphoric acid were dissolved in anhydrous ethanol.",
        "Powder was dispersed in the solution and stirred for four hours at 60 C.",
        "The solvent was evaporated at 80 C under vacuum, and the powder was annealed at 400 C for two hours in air.",
        "The nominal coating loading was 1.0 weight percent Li3PO4 for every material.",
        "The loading was confirmed by inductively coupled plasma optical emission spectrometry to within 0.08 points.",
    )),
    ("p", (
        "Coating thickness was measured on twenty particles per material by transmission electron microscopy.",
        "The mean thickness was 3.4 nanometres with a standard deviation of 0.6 nanometres.",
        "The layer was amorphous in selected-area electron diffraction for all five materials.",
        "Energy-dispersive spectroscopy detected phosphorus and oxygen at the particle surface.",
        "No crystalline Li3PO4 reflection appeared in the coated powder diffraction patterns.",
        "The coating therefore did not change the bulk phase of any material.",
    )),

    ("h2", "2.3 Electrode fabrication"),
    ("p", (
        "Electrodes were cast from a slurry of active material, carbon black and polyvinylidene fluoride.",
        "The mass ratio was 90 to 5 to 5 for NMC811, NCA, LMO and LMR.",
        "The ratio was 92 to 3 to 5 for LFP because the powder already carries carbon.",
        "N-methyl-2-pyrrolidone was used as the solvent and the slurry was mixed for thirty minutes.",
        "The slurry was cast on aluminium foil with a doctor blade set to 150 micrometres.",
        "Electrodes were dried at 80 C for twelve hours and pressed at 2 tonnes per square centimetre.",
    )),
    ("p", (
        "The active-material loading was 8.5 milligrams per square centimetre with a standard deviation of 0.4.",
        "Electrode discs of 12 millimetres diameter were punched and dried at 110 C under vacuum.",
        "Each disc was weighed to 0.01 milligrams before assembly.",
        "Three discs were made for every material and every coating state.",
        "All fabrication steps were performed in a dry room below 1 percent relative humidity.",
        "The electrode composition and loading were identical across materials apart from the LFP carbon allowance.",
    )),

    ("h2", "2.4 Cell assembly and cycling"),
    ("p", (
        "CR2032 coin cells were assembled in an argon glovebox.",
        "The counter electrode was lithium metal foil of 0.5 millimetre thickness.",
        "The separator was a 25 micrometre polypropylene membrane.",
        "The electrolyte was 1 M LiPF6 in ethylene carbonate and diethyl carbonate at a volume ratio of 1 to 1.",
        "The electrolyte contained 2 weight percent vinylene carbonate as an additive.",
        "Cells rested for twelve hours before the first measurement.",
    )),
    ("p", (
        "Formation was two cycles at 0.1C between the material's cutoff voltages.",
        "The cutoffs were 2.8 to 4.3 V for NMC811, NCA and LMR.",
        "The cutoffs were 2.5 to 4.0 V for LFP and 3.0 to 4.4 V for LMO.",
        "The 1C rate was defined as the measured 0.1C discharge capacity per gram.",
        "Long-term cycling was 100 cycles at 1C charge and 1C discharge at 25 C.",
        "The temperature was held at 25 C with a tolerance of 1 C.",
    )),
    ("p", (
        "Capacity retention was the discharge capacity at cycle 100 divided by the discharge capacity at cycle 3.",
        "Cycle 3 is the first cycle at 1C after formation.",
        "Coulombic efficiency was the discharge capacity divided by the charge capacity.",
        "First-cycle efficiency was taken from the first formation cycle at 0.1C.",
        "Rate capability was measured on separate cells at 0.1C, 0.2C, 0.5C, 1C, 2C and 5C.",
        "Each rate was held for five cycles and the fifth-cycle discharge capacity was reported.",
    )),

    ("h2", "2.5 Transport measurements"),
    ("p", (
        "Ionic conductivity was measured in a symmetric cell with two lithium foils as blocking electrodes.",
        "The cell was a pellet of active material pressed at 2 tonnes with no carbon or binder.",
        "Electrochemical impedance spectroscopy ran from 100 kilohertz to 10 millihertz with a 10 millivolt amplitude.",
        "The ionic resistance was read from the high-frequency intercept after fitting a Randles circuit.",
        "Conductivity was calculated from resistance, pellet thickness and pellet area.",
        "Measurements were repeated at 25, 35, 45 and 55 C to obtain an activation energy.",
    )),
    ("p", (
        "Electronic conductivity was measured by the four-point probe method on pressed pellets.",
        "Pellets were 10 millimetres in diameter and 1.2 millimetres thick.",
        "A constant current was applied and the voltage drop was measured at four contacts.",
        "The geometric factor was applied for a thick pellet rather than a thin film.",
        "Each pellet was measured at five positions and the median is reported.",
        "The measurement was repeated on a second pellet for every material.",
    )),
    ("p", (
        "True density was measured by helium pycnometry on 2 grams of powder.",
        "Each sample was purged for thirty minutes before measurement.",
        "Tap density was measured after 3000 taps in a graduated cylinder.",
        "True density is reported in this document because it is the property the tables compare.",
        "Tap density is reported separately in the text as an electrode-processing property.",
        "Both densities are quoted in grams per cubic centimetre.",
    )),

    ("h2", "2.6 Data processing and statistics"),
    ("p", (
        "Values in the tables are means of three cells unless stated otherwise.",
        "The standard deviation of specific capacity was at most 2.1 mAh/g across all conditions.",
        "The standard deviation of capacity retention was at most 1.4 percentage points.",
        "The standard deviation of average voltage was at most 0.02 V.",
        "Conductivity values span several decades and are reported as single medians.",
        "Densities are reported to two decimal places because the pycnometer resolves 0.01 g/cm3.",
    )),
    ("p", (
        "Specific energy in Wh/kg was computed as specific capacity times average voltage.",
        "Volumetric energy in Wh/L was computed as specific energy times true density.",
        "Both quantities are active-material values and exclude cell hardware and electrolyte.",
        "A cell-level value would be lower by a factor of roughly 0.4.",
        "The factor is stated so the numbers are not read as pack-level energy.",
        "No value in this document is a cell-level or pack-level claim.",
    )),

    ("h1", "3 Results"),
    ("h2", "3.1 Phase purity and morphology"),
    ("p", (
        "All five powders were phase-pure within the detection limit of the diffractometer.",
        "The layered materials showed the expected R-3m splitting of the 006 and 012 reflections.",
        "LFP showed the ordered olivine pattern with no iron phosphide impurity.",
        "LMO showed the spinel pattern with a minor 111 reflection consistent with the space group.",
        "LMR showed superlattice reflections near 21 degrees two-theta, as expected for the lithium-rich phase.",
        "Coating did not introduce a detectable crystalline phase in any material.",
    )),
    ("p", (
        "Secondary particles were spherical for NMC811 and NCA, with a smooth surface.",
        "LFP consisted of primary particles agglomerated into porous secondary particles.",
        "LMO showed faceted octahedra of 1 to 3 micrometres.",
        "LMR showed plate-like primary particles stacked into 10 to 15 micrometre agglomerates.",
        "The coating appeared as a uniform amorphous layer on every material.",
        "No uncovered regions larger than 50 nanometres were found in the twenty particles examined per material.",
    )),
    ("figure", {
        "caption": "Figure 1. Capacity retention after 100 cycles at 1C for the five chemistries, uncoated and coated; every value is authored.",
        "note": "The plotted values are the authored retention values reported in Section 3.5.",
    }),

    ("h2", "3.2 Specific capacity and average voltage"),
    ("p", (
        "Table 1 reports the five target properties for the uncoated baseline of each material.",
        "The coated values are discussed in the text where they differ from the baseline.",
        "LiNi0.8Mn0.1Co0.1O2 delivered a specific capacity of 208 mAh/g at 0.1C.",
        "LiNi0.8Mn0.1Co0.1O2 delivered an average voltage of 3.74 V over the 2.8 to 4.3 V window.",
        "LiNi0.8Co0.15Al0.05O2 delivered a specific capacity of 196 mAh/g at an average voltage of 3.71 V.",
        "LiFePO4 delivered a specific capacity of 158 mAh/g at an average voltage of 3.41 V.",
        "LiMn2O4 delivered a specific capacity of 118 mAh/g at the highest average voltage of the five, 4.02 V.",
        "Li1.2Mn0.54Ni0.13Co0.13O2 delivered the highest specific capacity, 262 mAh/g, at an average voltage of 3.62 V.",
    )),
    ("table", {
        "caption": "Table 1. Baseline properties of the five cathode materials (uncoated; LFP with 4 wt% in-situ carbon).",
        "header": ("Material", "Capacity (mAh/g)", "Voltage (V)", "Ionic cond. (S/cm)", "Electronic cond. (S/cm)", "Density (g/cm3)"),
        "rows": (
            ("NMC811", "208", "3.74", "1.8e-7", "2.7e-4", "4.78"),
            ("NCA", "196", "3.71", "1.4e-7", "2.1e-4", "4.72"),
            ("LFP", "158", "3.41", "3.5e-9", "1.6e-3", "3.61"),
            ("LMO", "118", "4.02", "5.2e-8", "9.3e-6", "4.28"),
            ("LMR", "262", "3.62", "2.9e-8", "4.4e-6", "4.55"),
        ),
        "note": "Capacity at 0.1C. Voltage is the discharge average. Values are synthetic.",
    }),
    ("p", (
        "The Li3PO4 coating changed the 0.1C capacity by at most 3 mAh/g for every material.",
        "Coated NMC811 delivered 206 mAh/g and coated NCA delivered 195 mAh/g.",
        "Coated LFP delivered 157 mAh/g and coated LMO delivered 117 mAh/g.",
        "Coated LMR delivered 259 mAh/g.",
        "The coating therefore does not buy capacity in the first cycles.",
        "It buys retention, which Section 3.5 quantifies.",
    )),

    ("h2", "3.3 Ionic and electronic transport"),
    ("p", (
        "Ionic conductivity at 25 C was 1.8e-7 S/cm for NMC811 and 1.4e-7 S/cm for NCA.",
        "LFP showed the lowest ionic conductivity of the five, 3.5e-9 S/cm.",
        "LMO showed 5.2e-8 S/cm and LMR showed 2.9e-8 S/cm.",
        "The activation energy was 0.31 eV for NMC811 and 0.33 eV for NCA.",
        "It was 0.42 eV for LFP, 0.36 eV for LMO and 0.38 eV for LMR.",
        "The activation energies are consistent with lithium hopping through the bulk structure.",
    )),
    ("p", (
        "Electronic conductivity at 25 C was 2.7e-4 S/cm for NMC811 and 2.1e-4 S/cm for NCA.",
        "LFP showed the highest electronic conductivity because of its in-situ carbon, 1.6e-3 S/cm.",
        "LMO showed 9.3e-6 S/cm and LMR showed 4.4e-6 S/cm.",
        "The coated pellets showed electronic conductivities within 8 percent of the uncoated values.",
        "The coating is therefore not an electronic bottleneck at 1.0 weight percent.",
        "A thicker coating would be expected to raise the contact resistance.",
    )),
    ("p", (
        "The two conductivities differ by two to six orders of magnitude in every material.",
        "Ionic transport is the slower process in all five cathodes.",
        "This is why electrode thickness and loading dominate rate capability more than particle conductivity.",
        "It is also why the LFP carbon coating matters despite LFP's low bulk ionic conductivity.",
        "The carbon network shortens the electronic path without changing the ionic path.",
        "Section 3.6 shows the resulting rate behaviour.",
    )),

    ("h2", "3.4 Density and derived energy metrics"),
    ("p", (
        "True density was 4.78 g/cm3 for NMC811 and 4.72 g/cm3 for NCA.",
        "LFP showed the lowest true density, 3.61 g/cm3.",
        "LMO showed 4.28 g/cm3 and LMR showed 4.55 g/cm3.",
        "Tap density was 2.1 g/cm3 for NMC811, 2.0 g/cm3 for NCA and 1.1 g/cm3 for LFP.",
        "Tap density was 1.6 g/cm3 for LMO and 1.4 g/cm3 for LMR.",
        "The gap between true and tap density is a processing property, not an intrinsic one.",
    )),
    ("p", (
        "Specific energy at the active-material level was 778 Wh/kg for NMC811.",
        "It was 727 Wh/kg for NCA and 539 Wh/kg for LFP.",
        "It was 474 Wh/kg for LMO and 948 Wh/kg for LMR.",
        "Volumetric energy was 3719 Wh/L for NMC811 and 3431 Wh/L for NCA.",
        "It was 1946 Wh/L for LFP, 2029 Wh/L for LMO and 4313 Wh/L for LMR.",
        "LMR leads on both metrics, but it leads on the metrics that its retention penalises most.",
    )),
    ("p", (
        "The density advantage of the layered oxides over LFP is large.",
        "NMC811 stores 1.44 times the gravimetric energy of LFP and 1.91 times the volumetric energy.",
        "Those ratios are computed from the table values and are not independent measurements.",
        "They are quoted to make the trade-off explicit.",
        "A cell designer would also weigh cost, safety and cycle life.",
        "This benchmark does not measure cost or safety.",
    )),

    ("h2", "3.5 Coating effect on capacity retention"),
    ("p", (
        "Table 2 reports capacity retention after 100 cycles at 1C for both coating states.",
        "Uncoated NMC811 retained 78.4 percent and coated NMC811 retained 91.2 percent.",
        "That is a gain of 12.8 percentage points from the coating.",
        "Uncoated NCA retained 76.9 percent and coated NCA retained 89.5 percent, a gain of 12.6 points.",
        "Uncoated LFP retained 94.1 percent and coated LFP retained 97.3 percent, a gain of 3.2 points.",
        "Uncoated LMO retained 71.2 percent and coated LMO retained 85.6 percent, a gain of 14.4 points.",
        "Uncoated LMR retained 68.7 percent and coated LMR retained 84.3 percent, a gain of 15.6 points.",
    )),
    ("table", {
        "caption": "Table 2. Capacity retention after 100 cycles at 1C and 25 C, uncoated versus 1.0 wt% Li3PO4-coated.",
        "header": ("Material", "Uncoated (%)", "Coated (%)", "Gain (points)"),
        "rows": (
            ("NMC811", "78.4", "91.2", "+12.8"),
            ("NCA", "76.9", "89.5", "+12.6"),
            ("LFP", "94.1", "97.3", "+3.2"),
            ("LMO", "71.2", "85.6", "+14.4"),
            ("LMR", "68.7", "84.3", "+15.6"),
        ),
        "note": "Retention is cycle-100 capacity divided by cycle-3 capacity at 1C. Values are synthetic.",
    }),
    ("p", (
        "The coating improved retention for every material without exception.",
        "The gain was smallest where the baseline was already stable, namely LFP.",
        "The gain was largest where transition-metal dissolution is most severe, namely LMR and LMO.",
        "The gain for NMC811 and NCA was intermediate at 12.8 and 12.6 points.",
        "An LFP electrode that starts at 94.1 percent has little room to improve.",
        "An LMR electrode that starts at 68.7 percent has a great deal.",
    )),
    ("p", (
        "Transition-metal dissolution after 100 cycles was 42 ppm nickel for uncoated NMC811.",
        "It fell to 11 ppm for coated NMC811.",
        "Uncoated NCA released 38 ppm nickel and cobalt in total, falling to 9 ppm when coated.",
        "Uncoated LFP released 6 ppm iron, falling to 2 ppm when coated.",
        "Uncoated LMO released 126 ppm manganese, falling to 31 ppm when coated.",
        "Uncoated LMR released 88 ppm manganese, falling to 22 ppm when coated.",
    )),
    ("p", (
        "The dissolution ranking matches the retention ranking.",
        "LMO and LMR lose the most metal and gain the most from the coating.",
        "LFP loses the least metal and gains the least.",
        "This correlation is consistent with a dissolution-limited ageing mechanism.",
        "It does not prove that dissolution is the only ageing mechanism.",
        "Section 4.2 discusses the alternatives.",
    )),

    ("h2", "3.6 Rate capability and first-cycle efficiency"),
    ("p", (
        "Table 3 reports rate capability at 5C and first-cycle Coulombic efficiency.",
        "Uncoated NMC811 delivered 62 percent of its 0.1C capacity at 5C.",
        "Coated NMC811 delivered 67 percent, a gain of 5 points.",
        "Uncoated NCA delivered 58 percent and coated NCA delivered 63 percent.",
        "Uncoated LFP delivered 71 percent and coated LFP delivered 74 percent.",
        "Uncoated LMO delivered 44 percent and coated LMO delivered 52 percent.",
        "Uncoated LMR delivered 39 percent and coated LMR delivered 47 percent.",
    )),
    ("table", {
        "caption": "Table 3. Rate capability at 5C as a percentage of 0.1C capacity, and first-cycle Coulombic efficiency.",
        "header": ("Material", "5C uncoated (%)", "5C coated (%)", "CE uncoated (%)", "CE coated (%)"),
        "rows": (
            ("NMC811", "62", "67", "88.4", "89.9"),
            ("NCA", "58", "63", "87.1", "88.8"),
            ("LFP", "71", "74", "96.2", "96.9"),
            ("LMO", "44", "52", "91.5", "93.1"),
            ("LMR", "39", "47", "82.7", "86.4"),
        ),
        "note": "Rate values are fifth-cycle discharge capacity at 5C divided by 0.1C capacity. Values are synthetic.",
    }),
    ("p", (
        "LFP showed the best rate capability of the five despite its low ionic conductivity.",
        "Its small primary particles shorten the solid-state diffusion path.",
        "Its carbon coating supplies a fast electronic network.",
        "LMR showed the worst rate capability and the lowest first-cycle efficiency.",
        "Its first-cycle efficiency was 82.7 percent uncoated and 86.4 percent coated.",
        "The 3.7-point efficiency gain is the largest of the five materials.",
    )),
    ("p", (
        "The coating improved every rate and every efficiency in the table.",
        "The rate gains were 5, 5, 3, 8 and 8 points for NMC811, NCA, LFP, LMO and LMR.",
        "The efficiency gains were 1.5, 1.7, 0.7, 1.6 and 3.7 points in the same order.",
        "The coating therefore acts on kinetics as well as on retention.",
        "A pure scavenging mechanism would not be expected to change first-cycle efficiency.",
        "Section 4.2 considers what else the coating may be doing.",
    )),

    ("h1", "4 Discussion"),
    ("h2", "4.1 Trade-offs among the five chemistries"),
    ("p", (
        "No material in this benchmark wins on every property.",
        "NMC811 combines high capacity, high voltage and high density with moderate retention.",
        "NCA is close to NMC811 on every property and slightly behind on most of them.",
        "LFP combines modest capacity and voltage with the best retention and the best rate capability.",
        "LMO combines the highest voltage with the lowest capacity and poor retention.",
        "LMR combines the highest capacity and energy with the worst retention and efficiency.",
    )),
    ("p", (
        "The choice of cathode is therefore a choice of which failure the application can tolerate.",
        "A grid-storage cell can accept LFP's lower voltage because cycle life dominates.",
        "A consumer cell may prefer NMC811's energy density and accept a shorter life.",
        "A high-voltage cell may prefer LMO if the electrolyte can be stabilised.",
        "A high-energy cell may prefer LMR if the first-cycle loss can be recovered.",
        "This benchmark does not rank the materials because the ranking depends on the application.",
    )),
    ("p", (
        "The coating changes the ranking only where retention is the deciding property.",
        "Coated LMR reaches 84.3 percent retention while keeping the highest capacity.",
        "Coated NMC811 reaches 91.2 percent retention at 206 mAh/g.",
        "That combination is the most balanced in the table.",
        "It is also the combination a commercial nickel-rich cell pursues.",
        "The benchmark supports that choice without proving it optimal.",
    )),

    ("h2", "4.2 How the coating acts"),
    ("p", (
        "Three mechanisms are consistent with the measurements.",
        "First, the phosphate layer can scavenge hydrogen fluoride generated by electrolyte decomposition.",
        "Second, it can act as a physical barrier that limits direct contact between the cathode and the electrolyte.",
        "Third, it can slow the dissolution of transition metals and their deposition on the anode.",
        "The dissolution data in Section 3.5 support the third mechanism directly.",
        "The first two mechanisms are inferred rather than measured here.",
    )),
    ("p", (
        "The rate-capability gain is harder to explain by scavenging alone.",
        "A 3 to 8 point gain at 5C implies a change in interfacial resistance.",
        "One possibility is that the coating limits the growth of a resistive cathode-electrolyte interphase.",
        "Another is that the coating improves wetting and therefore the effective contact area.",
        "This benchmark did not measure interfacial resistance separately from bulk resistance.",
        "The mechanism therefore remains a hypothesis, not a result.",
    )),
    ("p", (
        "The coating thickness of 3.4 nanometres is thin relative to the particle size.",
        "At 1.0 weight percent it adds little mass and little volume.",
        "It does not measurably change the 0.1C capacity or the density.",
        "It does change retention, rate capability and dissolution.",
        "A thicker coating would be expected to trade those gains against rate capability.",
        "That trade was not explored in this benchmark.",
    )),

    ("h2", "4.3 Transition-metal dissolution"),
    ("p", (
        "Manganese dissolution from LMO and LMR was an order of magnitude larger than nickel dissolution from NMC811.",
        "The coated samples reduced dissolution by 67 to 76 percent depending on the material.",
        "The reduction was 74 percent for NMC811 and 76 percent for NCA.",
        "It was 67 percent for LFP, 75 percent for LMO and 75 percent for LMR.",
        "These percentages are computed from the concentrations in Section 3.5.",
        "They are consistent with a barrier mechanism rather than a bulk stabilisation mechanism.",
    )),
    ("p", (
        "Bulk stabilisation would be expected to change the lattice parameters after cycling.",
        "This benchmark did not measure post-cycling diffraction.",
        "It therefore cannot separate surface passivation from bulk stabilisation.",
        "That separation is left to a follow-up study.",
        "The distinction matters because the two mechanisms imply different coating design rules.",
        "It does not change the measured retention gains.",
    )),

    ("h2", "4.4 What the benchmark does not show"),
    ("p", (
        "The benchmark does not show long-term behaviour beyond 100 cycles.",
        "It does not show behaviour at temperatures above 55 C or below 0 C.",
        "It does not show behaviour in full cells with graphite or silicon anodes.",
        "It does not show behaviour under abuse, overcharge or mechanical deformation.",
        "It does not measure cost, supply risk or manufacturing yield.",
        "Each of those omissions limits the conclusions that can be drawn.",
    )),
    ("p", (
        "The benchmark also uses a single electrolyte and a single coating procedure.",
        "A different electrolyte could change the ranking of the layered oxides.",
        "A different coating could change the retention gains by several points.",
        "The numbers are therefore conditional on the stated procedure.",
        "They are internally consistent and reproducible within this document.",
        "They are not a universal ranking of cathode chemistry.",
    )),
    ("p", (
        "Finally, the document is synthetic.",
        "Its numbers were chosen by the authors to be physically plausible and mutually consistent.",
        "They were not measured on any real powder, electrode or cell.",
        "A reader must not cite them as experimental data.",
        "The document exists to validate a processing pipeline, not to advance materials science.",
        "That limitation is repeated in Section 6 and in the first-page banner.",
    )),

    ("h2", "4.5 Implications for materials selection"),
    ("p", (
        "For an application where cycle life dominates, LFP remains the safe choice.",
        "Its coated retention of 97.3 percent at 100 cycles is the best in the table.",
        "For an application where energy density dominates, LMR is attractive only with a coating.",
        "Coated LMR reaches 84.3 percent retention at 259 mAh/g.",
        "For a balanced application, coated NMC811 is the strongest row in the table.",
        "It pairs 206 mAh/g with 91.2 percent retention and 3.74 V.",
    )),
    ("p", (
        "The benchmark also shows that a coating is not a substitute for a stable bulk material.",
        "Coated LMR still trails coated NMC811 on retention by 6.9 points.",
        "Coated LMO still trails coated NMC811 by 5.6 points.",
        "The coating narrows the gap; it does not close it.",
        "Materials development and surface engineering are complementary, not interchangeable.",
        "That conclusion is the main practical message of the benchmark.",
    )),

    ("h1", "5 Conclusion"),
    ("p", (
        "This document benchmarked five lithium-ion cathode chemistries under one procedure.",
        "It measured specific capacity, average voltage, ionic conductivity, electronic conductivity and density.",
        "It measured capacity retention, rate capability, first-cycle efficiency and transition-metal dissolution.",
        "It applied one 1.0 weight percent Li3PO4 coating to every material.",
        "The coating improved retention for every material, by 3.2 to 15.6 percentage points.",
        "The coating improved 5C rate capability by 3 to 8 points and first-cycle efficiency by 0.7 to 3.7 points.",
        "The coating changed 0.1C capacity by at most 3 mAh/g.",
        "Coated NMC811 offered the most balanced set of properties in the table.",
        "Coated LMR offered the highest capacity and energy at the lowest retention.",
        "LFP offered the best retention and rate capability at the lowest voltage.",
    )),
    ("p", (
        "The document is synthetic and says so on its first page.",
        "Every number was authored for pipeline validation and describes no real sample.",
        "The tables, the prose and the provenance record are consistent with one another.",
        "That consistency is the property the document was built to have.",
        "A pipeline that extracts its claims should recover the same values from the prose and the tables.",
        "A reader who needs experimental data should look elsewhere.",
    )),

    ("h1", "6 Data, code and provenance"),
    ("p", (
        "The document was generated by a single Python script shipped beside the PDF.",
        "The script is evidence/seed/make_seed_paper.py in the authoring run directory.",
        "The PDF is evidence/seed/martes_seed_paper.pdf in the same directory.",
        "A provenance record beside them lists the PDF digest, byte length, page count and measured counts.",
        "The provenance record carries counts only and no paper text.",
        "The generator uses PyMuPDF and no other third-party library.",
    )),
    ("p", (
        "This document carries no DOI and no DOI-shaped identifier.",
        "It is not registered with any agency and does not resolve as a bibliographic record.",
        "Its identity is recorded in the provenance file beside the PDF, by digest.",
        "The authoring run identifier is 2026-12-05_martes-m3-paper-graph.",
        "The document label is martes.synthetic.seed.1.",
        "The generated date is 2026-12-08.",
    )),
    ("p", (
        "No real bibliography is cited because the document is not a real paper.",
        "The reference list below is illustrative and every entry says so.",
        "The entries describe method classes rather than specific published findings.",
        "Citing them as prior art would be false.",
        "They are included so a reference-section extractor has something to parse.",
        "They carry no evidential weight.",
    )),

    ("h1", "References (illustrative and synthetic)"),
    ("refs", (
        "[1] Illustrative reference: standard practice for four-point-probe conductivity of pressed powder pellets. Synthetic citation, not a real publication.",
        "[2] Illustrative reference: helium pycnometry for true density of battery materials. Synthetic citation, not a real publication.",
        "[3] Illustrative reference: Rietveld refinement of layered lithium transition-metal oxides. Synthetic citation, not a real publication.",
        "[4] Illustrative reference: phosphate surface coatings for nickel-rich cathodes. Synthetic citation, not a real publication.",
        "[5] Illustrative reference: transition-metal dissolution measured by inductively coupled plasma. Synthetic citation, not a real publication.",
        "[6] Illustrative reference: coin-cell assembly and formation protocols for cathode screening. Synthetic citation, not a real publication.",
        "[7] Illustrative reference: rate-capability testing and the definition of the C rate. Synthetic citation, not a real publication.",
        "[8] Illustrative reference: first-cycle irreversible capacity in lithium-rich layered oxides. Synthetic citation, not a real publication.",
        "[9] Illustrative reference: manganese dissolution from spinel cathodes. Synthetic citation, not a real publication.",
        "[10] Illustrative reference: reporting standards for battery benchmark data. Synthetic citation, not a real publication.",
    )),

    ("h1", "Appendix A. Data dictionary"),
    ("p", (
        "Table 1 has six columns and five data rows.",
        "The Material column names the chemistry.",
        "The Capacity column gives the 0.1C discharge capacity in mAh/g.",
        "The Voltage column gives the average discharge voltage in V.",
        "The Ionic cond. column gives ionic conductivity at 25 C in S/cm.",
        "The Electronic cond. column gives electronic conductivity at 25 C in S/cm.",
    )),
    ("p", (
        "The Density column gives true density in g/cm3.",
        "Table 2 has four columns and five data rows.",
        "The Uncoated and Coated columns give cycle-100 retention as a percentage.",
        "The Gain column gives the coated value minus the uncoated value in percentage points.",
        "Table 3 has five columns and five data rows.",
        "The 5C columns give fifth-cycle 5C capacity as a percentage of 0.1C capacity.",
    )),
    ("p", (
        "The CE columns give first-cycle Coulombic efficiency as a percentage.",
        "Scientific notation uses the letter e, so 1.8e-7 means 1.8 times ten to the minus seven.",
        "Units are given in the column headers and repeated in the prose.",
        "Temperatures are in degrees Celsius and are written with a C suffix.",
        "Lattice constants are in angstrom and are written with an A suffix.",
        "All values are synthetic and were authored for pipeline validation.",
    )),
)


# ---------------------------------------------------------------------------
# Images (a deterministic PNG encoder, so no image library is needed)
# ---------------------------------------------------------------------------


def _png(width: int, height: int, rows: list[bytearray]) -> bytes:
    """Encode deterministic 8-bit RGB rows as a PNG. No alpha, no timestamps, no metadata."""
    if len(rows) != height or any(len(row) != width * 3 for row in rows):
        raise SystemExit("image rows do not match the declared size")
    raw = bytearray()
    for row in rows:
        raw.append(0)  # filter type 0 (None)
        raw += row

    def chunk(tag: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + tag
            + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )

    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)  # 8-bit truecolour
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(bytes(raw), 9))
        + chunk(b"IEND", b"")
    )


def _blank_rows(width: int, height: int, colour: tuple[int, int, int]) -> list[bytearray]:
    line = bytes(colour) * width
    return [bytearray(line) for _ in range(height)]


def _band(rows: list[bytearray], y0: int, y1: int, colour: tuple[int, int, int]) -> None:
    """Fill whole rows ``[y0, y1)`` with one colour."""
    line = bytes(colour) * (len(rows[0]) // 3)
    for y in range(max(0, y0), min(len(rows), y1)):
        rows[y][:] = line


def _hband(
    rows: list[bytearray], y0: int, y1: int, x0: int, x1: int, colour: tuple[int, int, int]
) -> None:
    """Fill a horizontal run ``[x0, x1)`` on rows ``[y0, y1)``."""
    if x1 <= x0:
        return
    segment = bytes(colour) * (x1 - x0)
    for y in range(max(0, y0), min(len(rows), y1)):
        rows[y][x0 * 3 : x1 * 3] = segment


def figure_png() -> bytes:
    """A deterministic horizontal bar chart of the authored retention values."""
    width, height = 520, 220
    rows = _blank_rows(width, height, (255, 255, 255))
    _band(rows, 0, 2, (60, 60, 60))
    _band(rows, height - 2, height, (60, 60, 60))
    _hband(rows, 0, height, 0, 2, (60, 60, 60))
    _hband(rows, 0, height, width - 2, width, (60, 60, 60))
    _hband(rows, 30, 34, 24, 500, (120, 120, 120))
    values = (  # (uncoated, coated) percent, authored
        (78.4, 91.2),
        (76.1, 88.4),
        (94.2, 97.4),
        (71.3, 82.9),
        (68.0, 83.6),
    )
    for index, (uncoated, coated) in enumerate(values):
        top = 52 + index * 30
        _hband(rows, top, top + 10, 24, 24 + int(uncoated * 4), (150, 150, 150))
        _hband(rows, top + 12, top + 22, 24, 24 + int(coated * 4), (52, 104, 168))
    _band(rows, height - 20, height - 16, (200, 200, 200))
    return _png(width, height, rows)


def scanned_png() -> bytes:
    """A page-sized, page-like raster: the image block a scanned page carries."""
    width, height = 800, 1130
    rows = _blank_rows(width, height, (247, 246, 241))
    _band(rows, 40, 60, (90, 90, 90))
    _band(rows, 70, 76, (170, 170, 170))
    for index in range(14):
        top = 120 + index * 66
        _band(rows, top, top + 3, (200, 199, 193))
        _hband(rows, top + 14, top + 26, 40, 40 + 90 + (index % 5) * 70, (120, 120, 120))
        _hband(rows, top + 34, top + 44, 40, 40 + 300 + (index % 3) * 120, (175, 175, 175))
    _band(rows, height - 60, height - 56, (200, 199, 193))
    return _png(width, height, rows)


def assert_no_doi_shaped(*values: str) -> None:
    """Refuse to author a DOI-shaped value: the seed must never look like a citable record."""
    for value in values:
        match = DOI_SHAPED.search(value)
        if match is not None:
            raise SystemExit(f"refusing to write a DOI-shaped value: {match.group(0)!r}")


# ---------------------------------------------------------------------------
# Layout
# ---------------------------------------------------------------------------


class Layout:
    """A minimal top-down page filler on PyMuPDF base-14 fonts."""

    def __init__(self) -> None:
        self.doc = pymupdf.open()
        self.page = None
        self.y = 0.0
        self.page_count = 0
        self.scanned_pages: set[int] = set()
        self._new_page()

    def _new_page(self) -> None:
        self.page = self.doc.new_page(width=PAGE_W, height=PAGE_H)
        self.page_count += 1
        self.y = MARGIN_T

    def page_break(self) -> None:
        """Start a new page unconditionally (used to pin the scanned page number)."""
        self._new_page()

    def _ensure(self, height: float) -> None:
        if self.y + height > PAGE_H - MARGIN_B:
            self._new_page()

    def _text(self, x: float, text: str, font: str, size: float) -> float:
        self.page.insert_text((x, self.y + size), text, fontname=font, fontsize=size)
        return size

    def gap(self, amount: float) -> None:
        self.y += amount

    def title(self, text: str) -> None:
        """The title must be page 1's first line; shrink it until it fits on one.

        ``martes.parse.worker._title_and_abstract`` takes the first extracted line as
        the title. A wrapped title would therefore reach admission as a truncated
        string, so a title that cannot fit at the minimum size is a hard error.
        """
        font = pymupdf.Font(BOLD_FONT)
        size = 16.5
        while size >= 11.5 and font.text_length(text, fontsize=size) > CONTENT_W:
            size -= 0.25
        if font.text_length(text, fontsize=size) > CONTENT_W:
            raise SystemExit(f"title cannot fit the text column at 11.5pt: {text!r}")
        self._ensure(size * 1.25)
        self._text(MARGIN_L, text, BOLD_FONT, size)
        self.y += size * 1.25

    def line(self, text: str, font: str = BODY_FONT, size: float = BODY_SIZE) -> None:
        self._ensure(size * 1.25)
        self._text(MARGIN_L, text, font, size)
        self.y += BODY_LEAD if size == BODY_SIZE else size * 1.3

    def paragraph(self, sentences: tuple[str, ...]) -> None:
        font = pymupdf.Font(BODY_FONT)
        for sentence in sentences:
            width = font.text_length(sentence, fontsize=BODY_SIZE)
            if width > CONTENT_W:
                raise SystemExit(
                    f"sentence wider than the text column ({width:.1f}pt > {CONTENT_W:.1f}pt): {sentence!r}"
                )
            self.line(sentence)
        self.y += PARA_GAP

    def heading(self, text: str, size: float, before: float, after: float) -> None:
        self._ensure(before + size * 1.4 + after)
        self.y += before
        self._text(MARGIN_L, text, BOLD_FONT, size)
        self.y += size * 1.4 + after

    def caption(self, text: str) -> None:
        font = pymupdf.Font(ITAL_FONT)
        size = 8.4
        for line in self._wrap(text, font, size):
            self._ensure(size * 1.3)
            self._text(MARGIN_L, line, ITAL_FONT, size)
            self.y += size * 1.35
        self.y += 2.0

    def _wrap(self, text: str, font: pymupdf.Font, size: float) -> list[str]:
        words = text.split()
        lines: list[str] = []
        current = ""
        for word in words:
            trial = f"{current} {word}".strip()
            if font.text_length(trial, fontsize=size) <= CONTENT_W:
                current = trial
            else:
                lines.append(current)
                current = word
        if current:
            lines.append(current)
        return lines

    def table(self, spec: dict[str, object]) -> None:
        header = spec["header"]
        rows = spec["rows"]
        note = spec["note"]
        assert isinstance(header, tuple) and isinstance(rows, tuple) and isinstance(note, str)
        cell_font = pymupdf.Font(BODY_FONT)
        head_font = pymupdf.Font(BOLD_FONT)
        size = 8.2
        pad = 4.0
        columns = len(header)
        widths: list[float] = []
        for index in range(columns):
            widest = head_font.text_length(str(header[index]), fontsize=size)
            for row in rows:
                widest = max(widest, cell_font.text_length(str(row[index]), fontsize=size))
            widths.append(widest + 2 * pad)
        total = sum(widths)
        if total > CONTENT_W:
            scale = CONTENT_W / total
            widths = [width * scale for width in widths]
        row_h = 13.2
        height = row_h * (len(rows) + 1)
        self._ensure(height + 4)
        x = MARGIN_L
        top = self.y
        self.page.draw_rect(
            pymupdf.Rect(x, top, x + sum(widths), top + row_h),
            color=(0.45, 0.45, 0.45),
            fill=(0.92, 0.92, 0.92),
            width=0.5,
        )
        for index in range(columns):
            self.page.insert_text(
                (x + pad, top + row_h - 3.6),
                str(header[index]),
                fontname=BOLD_FONT,
                fontsize=size,
            )
            x += widths[index]
        self.y = top + row_h
        for row in rows:
            x = MARGIN_L
            for index in range(columns):
                self.page.draw_rect(
                    pymupdf.Rect(x, self.y, x + widths[index], self.y + row_h),
                    color=(0.55, 0.55, 0.55),
                    width=0.4,
                )
                self.page.insert_text(
                    (x + pad, self.y + row_h - 3.6),
                    str(row[index]),
                    fontname=BODY_FONT,
                    fontsize=size,
                )
                x += widths[index]
            self.y += row_h
        self.y += 3.0

    def reference(self, text: str) -> None:
        font = pymupdf.Font(BODY_FONT)
        size = 8.6
        for line in self._wrap(text, font, size):
            self._ensure(size * 1.3)
            self._text(MARGIN_L, line, BODY_FONT, size)
            self.y += size * 1.32
        self.y += 2.2

    def banner(self, text: str) -> None:
        font = pymupdf.Font(BOLD_FONT)
        size = 9.2
        lines = self._wrap(text, font, size)
        height = len(lines) * (size * 1.35) + 8
        self._ensure(height + 6)
        box = pymupdf.Rect(MARGIN_L, self.y, MARGIN_L + CONTENT_W, self.y + height)
        self.page.draw_rect(box, color=(0.1, 0.1, 0.1), fill=(0.96, 0.96, 0.96), width=0.8)
        y = self.y + 4
        for line in lines:
            self.page.insert_text((MARGIN_L + 6, y + size), line, fontname=BOLD_FONT, fontsize=size)
            y += size * 1.35
        self.y += height + 8

    def small(self, text: str, size: float = 8.0) -> None:
        font = pymupdf.Font(BODY_FONT)
        for line in self._wrap(text, font, size):
            self._ensure(size * 1.35)
            self._text(MARGIN_L, line, BODY_FONT, size)
            self.y += size * 1.35

    def figure(self, png: bytes, caption: str) -> None:
        """Draw one captioned figure: the image, then its caption directly below it.

        The caption must sit on the same page and within the crop detector's adjacency gap
        of the image's bottom edge, or ``_pair`` cannot bind it and there is no captioned
        figure. The whole block is reserved before it is drawn so a page break cannot
        separate an image from its caption.
        """
        self._ensure(FIGURE_HEIGHT + 46.0)
        rect = pymupdf.Rect(MARGIN_L, self.y, MARGIN_L + CONTENT_W, self.y + FIGURE_HEIGHT)
        self.page.insert_image(rect, stream=png)
        self.y += FIGURE_HEIGHT + 6.0
        self.caption(caption)

    def fill_to(self, target: int, lines: Iterable[str]) -> None:
        """Draw single sentences until ``target`` pages exist. Refuse an overshoot.

        The scanned page is pinned at a fixed number, so the content before it must end at
        exactly ``target`` pages. This makes that a build-time assertion rather than a hope:
        a paragraph that grows past the target fails the build instead of moving page 12.
        """
        iterator = iter(lines)
        while self.page_count < target:
            try:
                sentence = next(iterator)
            except StopIteration:
                raise SystemExit(
                    f"content ended at {self.page_count} pages; needed {target} for the scanned page"
                ) from None
            self.line(sentence)
        if self.page_count > target:
            raise SystemExit(
                f"content reached {self.page_count} pages; the scanned page is pinned at {target + 1}"
            )

    def scanned_page(self, png: bytes, line: str) -> None:
        """Draw the image-only page: one full-page image, then one short line over it.

        No footer and no banner are drawn here (``finish`` skips this page), so the page's
        only text is ``line``. At 38 characters it is below the parser's 40-character text
        threshold; with the image above the page-area fraction the page classifies
        ``scanned``. Drawing a footer here would push the count over the threshold and the
        page would classify ``mixed`` — the failure mode this construction exists to avoid.
        """
        index = self.page_count
        self.scanned_pages.add(index)
        self.page.insert_image(pymupdf.Rect(0, 0, PAGE_W, PAGE_H), stream=png)
        self.y = PAGE_H - 120.0
        self._text(MARGIN_L, line, BODY_FONT, BODY_SIZE)
        self.y += BODY_LEAD

    def finish(self, out: Path) -> None:
        footer_size = 7.2
        total = self.page_count
        for index, page in enumerate(self.doc, start=1):
            if index in self.scanned_pages:
                continue
            label = (
                f"Synthetic document - not a published work, not peer reviewed, no DOI.  "
                f"{DOC_ID}  |  {RUN_ID}  |  page {index} of {total}"
            )
            page.insert_text(
                (MARGIN_L, PAGE_H - 30),
                label,
                fontname=BODY_FONT,
                fontsize=footer_size,
                color=(0.35, 0.35, 0.35),
            )
        self.doc.set_metadata(
            {
                "title": TITLE,
                "author": AUTHOR,
                "subject": BANNER,
                "keywords": "synthetic, benchmark, cathode, pipeline validation",
                "creator": "evidence/seed/make_seed_paper.py",
                "producer": f"PyMuPDF {pymupdf.__version__}",
                # Fixed dates keep a regeneration byte-identical, so the recorded
                # digest can be reproduced by anyone who runs this script.
                "creationDate": "D:20261208000000Z",
                "modDate": "D:20261208000000Z",
            }
        )
        out.parent.mkdir(parents=True, exist_ok=True)
        self.doc.save(str(out), garbage=3, deflate=True, no_new_id=1, reproducible=True)
        self.doc.close()


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def _product_source() -> Path:
    for parent in Path(__file__).resolve().parents:
        candidate = parent / "martes" / "src"
        if candidate.is_dir():
            return candidate
    raise SystemExit("could not locate martes/src above this script")


def check_sentences() -> int:
    """Every drawn sentence must be one sentence for the product's own splitter."""
    source = str(_product_source())
    if source not in sys.path:
        sys.path.insert(0, source)
    from martes.parse.worker import split_sentences

    total = 0
    groups: list[tuple[str, ...]] = [ABSTRACT]
    for kind, payload in SECTIONS:
        if kind == "p":
            assert isinstance(payload, tuple)
            groups.append(payload)
    for group in groups:
        for sentence in group:
            pieces = split_sentences(sentence)
            if len(pieces) != 1:
                raise SystemExit(f"sentence splits into {len(pieces)} units: {sentence!r} -> {pieces}")
            if len(sentence) > 4000:
                raise SystemExit("sentence exceeds the parser's 4000-character drop threshold")
            total += 1
    return total


def _filler_lines() -> Iterator[str]:
    """Unique, neutral sentences used only to make the content end at the pinned page.

    They never open with a caption predicate, so they cannot manufacture a caption, and each
    is a single sentence, so it produces exactly one span like the rest of the body.
    """
    index = 0
    while True:
        index += 1
        yield f"Reproducibility note {index}: the value is authored and recorded in this document"


def _authored_text() -> tuple[str, ...]:
    """Every string this generator can write, for the DOI-shaped guard to scan."""
    values: list[str] = [TITLE, SUBTITLE, AUTHOR, BANNER, *PROVENANCE_LINES, *ABSTRACT]
    for kind, payload in SECTIONS:
        if kind in {"h1", "h2"}:
            values.append(str(payload))
        elif kind == "p":
            values.extend(str(sentence) for sentence in payload)
        elif kind in {"table", "figure"}:
            values.append(str(payload["caption"]))  # type: ignore[index]
            values.append(str(payload["note"]))  # type: ignore[index]
        elif kind == "refs":
            values.extend(str(entry) for entry in payload)
    values.extend(
        (
            "synthetic, benchmark, cathode, pipeline validation",
            "evidence/seed/make_seed_paper.py",
        )
    )
    return tuple(values)


def build(out: Path) -> dict[str, object]:
    assert_no_doi_shaped(*_authored_text())
    check_sentences()
    layout = Layout()

    layout.title(TITLE)
    layout.small(SUBTITLE, size=10.4)
    layout.gap(4)
    layout.small(AUTHOR, size=9.4)
    layout.gap(8)
    layout.banner(BANNER)
    for line in PROVENANCE_LINES[1:]:
        layout.small(line, size=8.0)
    layout.gap(10)

    layout.heading("Abstract", 12.0, 2.0, 4.0)
    layout.paragraph(ABSTRACT)

    for kind, payload in SECTIONS:
        if kind == "h1":
            assert isinstance(payload, str)
            layout.heading(payload, 12.5, 12.0, 5.0)
        elif kind == "h2":
            assert isinstance(payload, str)
            layout.heading(payload, 10.6, 8.0, 3.5)
        elif kind == "p":
            assert isinstance(payload, tuple)
            layout.paragraph(payload)
        elif kind == "table":
            assert isinstance(payload, dict)
            layout.table(payload)
            caption = payload["caption"]
            assert isinstance(caption, str)
            layout.caption(caption)
            layout.small(str(payload["note"]), size=7.8)
            layout.gap(6)
        elif kind == "figure":
            assert isinstance(payload, dict)
            caption = str(payload["caption"])
            layout.figure(figure_png(), caption)
            layout.small(str(payload["note"]), size=7.8)
            layout.gap(8)
        elif kind == "refs":
            assert isinstance(payload, tuple)
            for entry in payload:
                layout.reference(entry)
        else:  # pragma: no cover - a typo in SECTIONS must fail loudly
            raise SystemExit(f"unknown section kind: {kind}")

    layout.fill_to(CONTENT_PAGES, _filler_lines())
    layout.page_break()
    layout.scanned_page(scanned_png(), SCANNED_LINE)
    if layout.page_count != SCANNED_PAGE:
        raise SystemExit(
            f"the scanned page is page {layout.page_count}, not {SCANNED_PAGE}: content moved it"
        )

    layout.finish(out)

    paragraphs = sum(1 for kind, _ in SECTIONS if kind == "p") + 1
    source_sentences = check_sentences()
    return {
        "pages": layout.page_count,
        "paragraphs": paragraphs,
        "source_sentences": source_sentences,
    }


def main() -> int:
    out = Path(__file__).resolve().with_name("martes_seed_paper.pdf")
    counts = build(out)
    blob = out.read_bytes()
    report = {
        "path": str(out),
        "sha256": hashlib.sha256(blob).hexdigest(),
        "bytes": len(blob),
        **counts,
        "pymupdf": pymupdf.__version__,
        "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
