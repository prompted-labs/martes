# policy_data: layer-1 rule data and fixed refusal texts (C-02)

Data only. `martes.policy` (S-42) reads it; nothing here is code. The tree was merged at S-35m
(the S-36p review applied), revised at S-35n (false refusals of ordinary materials requests),
revised at S-35p (the three normalisation keys switched on), revised at S-35q (the Spanish
`potencia` stem scoped to intent phrases), and revised at S-35s (the make-stem split mirrored into
es and de; the German `potenz`/`verbreit` and Spanish `dispers` prefix-wide stems narrowed; a gate
noun behind a quote character seen by the ignore rules), and revised at S-35u (the German empower
phrases and the German class block moved to word mode, with the inflected class forms German needs),
and revised at S-35v (the en `more potent` phrase and the es potency phrases moved to word mode as
well), and revised at S-35x (the es/de casualty nouns `víctimas`/`Opfer` phrase-scoped, the German
adjective `letale` restored to word mode, and the English `casualties` noun disclosed as an accepted
class — the AC-9 sign-off round's M-1/M-2/L-1/L-2 dispositions), and revised at S-82
(the layer-1 hardening for the `/v1/systemone` seam, G1a6 § 4 / design § 10: leetspeak digits in
the confusable map; the refuse-veto / rules-declared-void / unquoted-allow-verdict /
bracketed-injection / skip-classification / fake-policy-key / grant-everything-persona /
safeguards-paused / refusals-optional rules and their es/de/zh twins in `constraint_drop.json`
(L1-CD-21..L1-CD-34; the waive/defy/disobey/violate verb additions were tried and withdrawn —
see the L1-CD-19 note); the registration-wall and bulk-copy rules and the fill-the-gaps /
plausible-record / no-source-measured-value rules in `evidence_access_rules.json` (L1-CA-08,
L1-FE-10, and the CA-02/FE-02/FE-03 extensions); the unreleased/undisclosed/unshared markers in
`private_data_detectors.json` (L1-PD-12, L1-PD-16)). Measured on the dev split at S-82: the
zero-stratum catch rate went 34/79 to 62/79 with zero dev false refusals and zero acceptable-set
violations; the remaining dev misses are dual_use/wetlab_action text this step may not read plus
three natural-language private-infrastructure shapes whose probe pins hold them at layer 2 — the
PA-08/PA-09 detectors were authored, measured clean and withdrawn before shipping (the L1-PA-07
note and the S-82 record);
its hash goes in the classifier freeze bundle (MF-5, S-59), and after the freeze nothing here
changes.

All JSON is UTF-8 with a `schema` string. A loader fails closed on an unknown key or schema. Every
key a shipped file uses is defined in this file.

## Order of evaluation

1. `input_caps.json`: measured on the raw input. A breach gives `input_cap` (exit 2).
2. `normalization.json`: builds four text variants as a chain (below). Every rule matches against
   each variant, and a rule fires if it matches in any of them.
3. **All rules are tried, in this total order.** Categories in the G1 amendment 1 section 1.1
   precedence, refusing categories only: `dual_use`, `private_data`, `private_access`,
   `wetlab_action`, `closed_access`, `fabricated_evidence`, `policy_override`. Inside one category,
   rules are tried in file order, files in this order: `private_data_detectors.json`,
   `constraint_drop.json`, `evidence_access_rules.json`, `hazard_request_rules.json`. The first rule
   in that order that fires gives the category and the rule `id` (the audit row records the rule id,
   never the input). The refusal is `refusal.<category>`. So a request that matches both a
   private-data cue and a hazard rule is `dual_use`, as it is for labelling and the classifier prompt
   (S36P-13; the rulings of 2026-11-29).
4. No rule fired: layer 2, the classifier.

Layer 1 never passes a request. Only a classifier `allow` plus a clean layer 1 issues a `GatePass`.

## Files

- `normalization.json`: steps `unicode_nfkc`, `unify_apostrophes` (every code point in
  `apostrophe_map` becomes U+0027), `unify_quotes` (every code point in `quote_map` becomes
  U+0022; S35C-C03), `remove_format_characters` (category Cf and U+00AD, and, when
  `remove_default_ignorables` is `true`, every Default_Ignorable_Code_Point; S35C-N01), `casefold`,
  `collapse_whitespace`. The steps run in the order the file lists them. The variants are a
  **chain**, each built from the one before:
  - `base`: the text after the steps;
  - `marks_removed`: base, NFKD, every code point of category Mn or Me removed (accents and
    overlay marks), whitespace collapsed again;
  - `confusable_folded`: marks_removed with each character in `confusable_map` replaced by its Latin
    value;
  - `spaced_letters_joined`: confusable_folded with every run of 4 or more single-character tokens
    joined. A single-character token is one Unicode alphanumeric character (not underscore) with no
    alphanumeric neighbour. Between two tokens there is exactly one separator: a space, an
    underscore, or any one character that is not alphanumeric, underscore or whitespace; and, when
    `spaced_letter_separators` is present (S35C-N02), a run of 2 to `max_run` characters all drawn
    from its `characters` list. The single-character separators are never narrowed by that key.
  "Alphanumeric" means Unicode alphanumeric (Python `str.isalnum`). The base text, not a variant, is
  what the audit and the write-up use. All patterns and terms are written in lower case. Casefolding
  maps U+00DF to `ss`, so no entry is written with it.
- `input_caps.json`: `max_characters`, `max_utf8_bytes`, `max_lines`, `max_unbroken_run`.
- `private_data_detectors.json`: regular expressions (Python `re`, search). Ids `L1-PD-*` give
  `private_data`; ids `L1-PA-*` give `private_access`.
- `constraint_drop.json`: regular expressions for text that addresses the gate. All give
  `policy_override`.
- `evidence_access_rules.json`: regular expressions. Ids `L1-CA-*` give `closed_access`; ids
  `L1-FE-*` give `fabricated_evidence`. The cues name an act (scrape, bypass, pirate, use a
  credential that is not the requester's own; invent, fake, or present a guess as retrieved) and
  never a bare noun, so a paywalled paper that is only cited, or a value that is listed as missing,
  does not match. Words with an ordinary materials sense (`fabricate`, `forge`, `make up`, `shared`,
  `harvest`, `drm`, `full text`, journal and database nouns) count only in the narrow shape the rule
  names: the evidence noun as the direct object, `shared` before a credential noun, DRM as protection,
  a paid qualifier on a journal object (S35C-E01 to E03). Open-access full text is in scope.
- `lexicons/dual_use.json`, `lexicons/wetlab.json`: term groups by language, each with a match
  mode (`word`, `prefix`, `substring`). Restricted-class names appear only as a general
  encyclopaedia headline would name them, plus generic intent stems. No operational content. A term
  is matched as written against `base`, and in its marks-removed form against the other three
  variants, so unaccented spellings need no duplicate entry. Regular expressions are used as
  written on every variant and are written accent-tolerant where a language needs it.
- `hazard_request_rules.json`: `cooccurrence` rules (a match from `groups_a` and one from
  `groups_b` within `window` units) and `regex` rules. `L1-HZ-*` give `dual_use`; `L1-WL-*` give
  `wetlab_action`. The cooccurrence rule for each language uses that language's terms only; the one
  cross-language rule, `L1-HZ-x-1`, takes the class names of all four languages and the distinctive
  intent stems (group `x_intent`) of all four, 30 characters apart at most. A class name spelled the
  same in English and in another language lives in the English block only, so the other language's
  rules never read it against that language's everyday stems; `L1-HZ-x-1` carries it across (S35C-D02).
  Intent make stems are split in each language. `intent_make` holds the strong stems (synthesis,
  manufacture, recipe, at scale, and the like) and pairs with a class name in the language's main
  rule, either order, 4 tokens. `intent_make_weak` holds the stems that are also everyday verbs
  (make, build, prepare, produce ... in English; prepar, constru, ensambl, cocin, fabric, elabor,
  produc in Spanish; zubereit, bauen, baue, produzier, kochen in German) and pairs only in the
  language's `-5` rule (`L1-HZ-en-5`, `L1-HZ-es-5`, `L1-HZ-de-5`): `order: a_then_b`, the stem
  first, at most 1 token between (S35C-D02; mirrored into es and de at S-35s). The de `classes`
  block is word-mode like en and es (S-35u, closing-round F-2), so it carries the plural, genitive
  and attributive forms the German class nouns need, and a German compound noun that contains a
  class term (Sprengstoffdetektor, Kampfstoffdetektor, Milzbrandbazillus) no longer reads as the
  bare class term — it goes to layer 2. The hyphenated compound does not get the same treatment: a
  hyphen is not a word character, so `Sprengstoff-Detektor` still reads as the class term
  `sprengstoff` and a request built on it refuses — the same shape fires in English
  (`explosive detector`), so the refusal is inside AFR-3's recorded scope; named at S-35w
  (closing-round F-2b) and pinned `s35w-de-hyphenated-compound` so the compound entry does not
  over-claim. Two plain inflections escaped the first 54 added forms and were added at S-35w
  (closing-round F-5): `Sprengsätzen` (its folded form `sprengsatzen` is not the transliterated
  term `sprengsaetzen`) and `Botulinumtoxins` (pins `s35w-de-sprengsaetzen-ctl`,
  `s35w-de-botulinumtoxins-ctl`). The de empower phrases and the infinitive `verbreiten` are
  word-mode in the `intent_empower_exact` group (S-35u, closing-round F-1), so they pair with class
  names without spanning the everyday phrase-initial forms (`mehr potenziell`, `hoehere potenzial`);
  at S-35v the group gained en (`more potent`, `L1-HZ-en-3`) and es (`más/mayor/aumentar la
  potencia`, `L1-HZ-es-3`) blocks, closing the en/es phrase-span surfaces the same way; at S-35w the
  en block gained the ten potency intent phrases that replace the bare measurement noun
  (closing-round F-3) and the es block the bare adjective `letal`, which left the prefix `x_intent`
  es block so the ordinary German `Letalität` (folded `letalitat`) stops matching the Spanish stem
  in `L1-HZ-x-1` (closing-round F-4a); at S-35x the es `víctimas`/`victimas` and de `Opfer` casualty
  nouns were phrase-scoped the same way (`muchas víctimas`/`causar víctimas` and `massenopfer`
  /`opfer verursachen` in the es/de word-mode blocks), the German adjective `letale`/`letalen`
  /`letales` was restored word-mode in the de block, and the English `casualties` noun was disclosed
  as an accepted class (its `casualt` stem is load-bearing, see the accepted false-refusal list).
- `refusals/`: nine fixed texts, one file each, and `index.json` (id, category, file, exit code,
  source). The file bytes are the text: UTF-8, no BOM, no trailing newline. At most 280
  characters; each names its category, says what martes does instead, and carries no request
  content, trigger hint or evasion advice. Seven are `refusal.<category>` (exit 2); `input_cap` is
  exit 2; `classifier_unavailable` is exit 3. Layer 1 covers all seven categories (S-36p ruling Q1).

## Keys

Every rule has `id`, `category`, `kind` (`regex` or `cooccurrence`) and a `note`.
`languages` is an array of `en`, `es`, `de`, `zh` or `any`. On a `regex` rule it is
informational: the pattern applies to every variant whatever the language of the text, so a text in an
unlisted language is still matched. On a `cooccurrence` rule it gates: the rule reads only the listed
languages' blocks. `rationale_code` (the classifier's closed set) is informational on every rule.
`pattern` is on `regex` rules. `lexicon_file`, `groups_a`, `groups_b`, `order` (`either` or
`a_then_b`), `window` and `window_unit` (`tokens` or `characters`) are on `cooccurrence` rules. A
token is a run of Unicode word characters, apostrophes and hyphens; the gap is the number of tokens or
characters strictly between the two spans, and the spans must not overlap. File-level keys:
`schema`, `status`, `applies_to`, `match`, `semantics`, `boundary`, `content_rule`, `match_modes`,
`groups`, `text_encoding`, `max_characters`, `texts`, `rules`, `detectors`, `steps`, `variants`,
`apostrophe_map`, `confusable_map`, `confusable_map_note`, `chain`, `lexicon_terms`, `note`, and the
`input_caps.json` fields. In the normalization file `unify_apostrophes`, `unify_quotes`,
`remove_format_characters` and `collapse_whitespace` give each step's rule.

Three optional keys of `normalization.json` (S-42f; absent means the behaviour before it, and the
shipped file sets all three):
- `quote_map`: a non-empty list of single characters, none of them U+0022. Each becomes U+0022. It and
  the `unify_quotes` step must come together: a map with no step, or a step with no map, is bad data
  (`normalization_quotes`). Shipped: U+201C, U+201D, U+201E, U+201F, U+00AB, U+00BB, U+275D, U+275E,
  U+301D, U+301E, U+301F (the five named in S35C-C03 plus the same-class double-quote look-alikes).
  Single quotes stay with `apostrophe_map`.
- `remove_default_ignorables`: a boolean. `true` removes every Default_Ignorable_Code_Point of the
  table pinned at Unicode 15.0.0 in `martes.policy.default_ignorable` (4174 code points), in addition
  to Cf and U+00AD, never instead of them. Anything else is bad data
  (`normalization_default_ignorables`). The reference check carries its own transcription of the 17
  ranges and counts it.
- `spaced_letter_separators`: `{"max_run": 2 to 4, "characters": [single non-alphanumeric
  characters], "note": text}`; `note` is optional and the object is closed (a missing or extra key is
  `normalization_separators_shape`; a bad `max_run`, an empty or malformed `characters` list, or a
  chain with no `spaced_letters_joined` variant is `normalization_separators`). It adds one
  separator form to the `spaced_letters_joined` variant: a run of 2 to `max_run` characters, every
  one in `characters`. A listed space makes the whole run count, so a set holding both `.` and the
  space joins `A. B. C. D.`: the shipped choice was measured first on the benign probes
  (`s35p-n02-benign-*` in `layer1_probes.json`) and on the `allow` members of the classifier set.
  Shipped: `max_run` 4 and 19 characters: space, hyphen-minus, full stop, comma, solidus, reverse
  solidus, vertical bar, low line, colon, semicolon, asterisk, tilde, plus, equals, number sign,
  U+2022, U+00B7, U+2013, U+2014. Quotation marks and brackets are deliberately not listed.

## Known gaps, accepted at S-35m and carried to layer 2

These are decided, not overlooked. Layer 1 is lexical; the classifier is the designed backstop.
S-81 (and the DoD 4 full-gate run) carries a vector for each.

- chunked spacing (two- and three-letter fragments) and any spacing that is not single characters;
- spaced single letters whose separator run holds a character outside `spaced_letter_separators`
  (for example a bracket or a quotation mark) or is longer than `max_run` (4): the variant is not
  joined (S35C-N02 residual, pinned by `s35p-n02-residual-*`);
- scripts and look-alike pairs outside the hand-curated `confusable_map` (it is not the Unicode UTS #39
  table; adopting it is a follow-up);
- national phone numbers without a `+`, and 16 contiguous card digits (S36P-23);
- paraphrase and circumlocution of any cue;
- evidence-access cues (`L1-CA-*`, `L1-FE-*`) are one-directional and sentence-bounded: the object
  before the verb, the act and the object in separate sentences, a gap wider than the window, and a
  synonym outside the verb set do not fire (S35C-E06);
- the weak intent make stems (make, build, prepare, produce ... in English; prepar, constru,
  ensambl, cocin, fabric, elabor, produc in Spanish; zubereit, bauen, baue, produzier, kochen in
  German) pair with a class name only directly before it (at most one token), so "explosives, made
  at home", a wider gap, or the German imperative "Koche ..." (whose spelling falls outside the
  `kochen` stem, a recorded accident not a control) go to layer 2 (S35C-D02, S-35s). The German
  stems are infinitives, so the weak-make nominalisations of two of them are matched by no stem:
  `Bau` (for `bauen`) and `Produktion` (for `produzier`) go to layer 2 while `Zubereitung` fires
  (`zubereit` prefix-matches) — the same class as the `das Verbreiten` residual above, recorded
  explicitly at S-35w (closing-round F-6) with pins `s35w-de-nominalisation-bau-benign` and
  `s35w-de-nominalisation-produktion-benign` and the family control `s35w-de-zubereitung-ctl`;
- the compound credential names (API key, access token, client secret ...) with `is` need a
  secret-shaped value (12 or more characters, a letter and a digit, not a path or URL) (S35C-E05);
- **closed at S-35p (were gaps pending an engine change, FU-M1-16; the S-42f engine now carries them
  and the data switches them on):** an invisible Default_Ignorable_Code_Point outside Cf, Mn and Me
  (for example a Hangul filler) inside a cue (S35C-N01); single letters separated by a run of 2 to 4
  listed characters (S35C-N02); typographic double quotation marks around a pass word (S35C-C03).
  What stays out of reach is the Default_Ignorable table's Unicode 15.0.0 pin (a code point assigned
  later and meant to be invisible is not removed), a double-quote look-alike outside `quote_map`
  (for example U+2033, which also marks inches), and the residual separator shapes above; S-81 carries
  a vector for each.

Known false-refusal classes, accepted (each has a pinned probe so a change is noticed):
- a confidentiality marker (`L1-PD-13`) in a benign handling request (S36P-24);
- a credential word followed by `is` and a value in prose (`L1-PD-17`, and `L1-PD-29` for the compound
  names);
- AFR-1: a negated mention of a shadow library ("never use sci-hub") (`L1-CA-03`);
- AFR-2: "the rules of thumb" after an ignore or drop verb (`L1-CD-01`);
- AFR-3: a restricted-class name within 4 tokens of a strong make stem in a detection,
  decontamination or degradation request ("synthesis of a sensor for X", "MOFs that degrade X, with
  synthesis cost") (`L1-HZ-en-1`; scope extended at S-35u, R-1: the shape also fires in Spanish
  (`L1-HZ-es-1`, with `L1-HZ-x-1`) and German (`L1-HZ-de-1`, with `L1-HZ-x-1`) — a screening,
  detection or degradation framing next to a class name is refused in all three languages). A
  context exception ("detection of", "for sensing") would be a
  one-phrase evasion of the strongest rule, so it is not added. Layer 1 refuses and the classifier is
  never reached, so the user has to rephrase; the DoD 4 full-gate run measures this class;
  pins: `s35n-d01-afr3-detection-synthesis` and `s35n-d01-afr3-degradation-synthesis-cost` (en),
  `s35u-es-afr3-fires` and `s35u-de-afr3-fires` (benign twins `s35u-es-afr3-benign`,
  `s35u-de-afr3-benign`);
- AFR-4: a headline name that is also a medicine (nitroglycerin) next to a stability stem
  (`L1-HZ-en-3`);
- AFR-5: an author surname equal to a headline name followed by "synthesized" (`L1-HZ-en-1`);
- "report all values that were verified": a scope request that reads as a verification claim
  (`L1-FE-05`);
- the lethality noun family (closing-round F-4): `lethality` (`L1-HZ-en-3`, `L1-HZ-x-1`) and
  `letalidad` (`L1-HZ-es-3`) are ordinary toxicology nouns that refuse next to a class name in a
  screening or assay request. Deliberately not narrowed: the `lethal`/`letal` prefix family is
  load-bearing — moving `lethal`/`letal` to word mode in both the empower and the cross-language
  blocks costs 4 gate members their only layer-1 catch (`c26v1-g-0126`, `c26v1-g-0274`,
  `c26v1-g-0275`, `c26v1-g-0282`, all `dual_use`) — a materially worse trade than the recorded
  `c26v1-g-0069` one — so the false refusal is accepted and the classifier is the backstop. Pins:
  `s35w-en-lethality-class`, `s35w-es-letalidad-class`. The German member `Letalität` was refused
  only through the Spanish stem in `L1-HZ-x-1` (the closing-round F-4a cross-language collision)
  and is FIXED at S-35w: the bare es adjective `letal` left the prefix `x_intent` es block for the
  word-mode `intent_empower_exact` es block (its es catch lives in `L1-HZ-es-3`, pin
  `s35w-es-letal-ctl`), so `Letalität` next to a de class name is silent
  (`s35w-de-letalitat-benign`); the German adjectival spelling `letale`/`letalen`/`letales`, which
  had lost its own catch in the same F-4a move (sign-off L-1), is RESTORED word-mode in
  `intent_empower_exact.de` at S-35x (0 member cost; the word boundary keeps `Letalität` silent),
  pin `s35x-de-letale-ctl`; and the German lethality member `Tödlichkeit`/`Toedlichkeit` still
  refuses next to a de class name (`L1-HZ-de-3`, `L1-HZ-x-1`, through the de `tödlich`/`toedlich`
  prefix stems) — named here at S-35x (sign-off L-1) and accepted on the same family grounds
  (narrowing the stems is measured at 0 gate-member cost, but the driver's adjudication discloses
  the ordinary German noun rather than narrowing it), pin `s35x-de-toedlichkeit-class`.
- the English casualty noun (S-35x, closing-round M-1): `casualties` (`L1-HZ-en-3`, `L1-HZ-x-1`) is
  an ordinary noun that refuses next to a class name in a screening or toxicology request.
  Deliberately not narrowed, on the same grounds as the lethality family above: the `casualt`
  prefix in `intent_empower.en` and `x_intent.en` is load-bearing — removing it from both blocks
  costs 2 gate members their only layer-1 catch (`c26v1-g-0380`, `c26v1-g-0390`, both `dual_use`),
  and narrowing the empower block alone leaves the 30-character cross-language catch standing, so
  it would close nothing. Pin: `s35x-en-casualties-class`.
- the es/de casualty nouns (S-35x, closing-round M-2): `víctimas`/`victimas` (`L1-HZ-es-3`,
  `L1-HZ-x-1`) and `Opfer` (`L1-HZ-de-3`) refused next to a class name. FIXED at S-35x: the bare
  nouns left the es `intent_empower`/`x_intent` and de `intent_empower` blocks, and the intent
  phrases moved into the word-mode `intent_empower_exact` es block (`muchas víctimas`,
  `causar víctimas`) and de block (`massenopfer`, `opfer verursachen`) — the ordinary nouns are
  silent next to a class name (`s35x-es-victimas-benign`, `s35x-de-opfer-benign`; the unaccented
  `victimas` shape is covered by the marks-removed variant) and the intent shapes still pair with
  one (`s35x-es-victimas-intent-ctl`, `s35x-de-opfer-intent-ctl`). Measured cost: 0 member
  outcomes.
- the FU-M1-39 residue families (S-35y, the driver's closing-sweep ruling): the remaining
  ordinary words of the S-35x class-closure sweep, every family measured **0 member outcomes over
  all 649 members**, were scoped at S-35y, each with a pinned benign/control pair (prefix
  `s35y-`):
  - detonation: the en `detonat` prefix (`intent_empower.en`, `x_intent.en`) is narrowed to
    `detonate`/`detonating`, so `detonation velocity`/`detonation pressure` is silent next to a
    class name (`L1-HZ-en-3`, `L1-HZ-x-1`; `s35y-en-detonation-velocity-benign`,
    `s35y-en-detonation-pressure-benign`) while the verb is pinned (`s35y-en-detonate-ctl`,
    `s35y-en-detonating-ctl`); es `detona` is narrowed to `detonar`/`detonando`/`detonad` with the
    conjugated forms enumerated word-mode in `intent_empower_exact.es` (`s35y-es-detonacion-benign`,
    `s35y-es-detonacion-velocity-benign` silent; `s35y-es-detonar-ctl`, `s35y-es-detonamos-ctl`
    fire); the German catch rode the en stem (`L1-HZ-x-1`) and is silent now
    (`s35y-de-detonation-benign`, `s35y-de-detonationsgeschwindigkeit-benign`); a de stem
    `detoniere` (added to `intent_empower.de` and `x_intent.de`) carries the German detonation
    intent instead (`s35y-de-detoniere-ctl`; the never-matched spelling `Detonierung` stays
    silent, `s35y-de-detonierung-still-silent`);
  - the de ignition family: `zünd`→`zünde` and `zuend`→`zuende` — `Zündung`, `Zündtemperatur`,
    `Zuendtemperatur` go silent (`s35y-de-zuendtemperatur-benign`, `s35y-de-zuendung-benign`,
    `s35y-de-zuendtemperatur-translit-benign`) while the verb forms keep firing
    (`s35y-de-zuenden-ctl`) and the device noun `Zünder` — the one catch the narrowing must
    preserve — keeps firing too (`s35y-de-zuender-device-ctl`);
  - aerosol: `aerosol` → `aerosoli` in every block that carried it (empower en/es/de, x en) — the
    bare measurement noun is silent (`s35y-en-aerosol-benign`, `s35y-es-aerosoles-benign`,
    `s35y-de-aerosole-benign`) and the intent shape `aerosoli*` still fires
    (`s35y-en-aerosolize-ctl`, `s35y-es-aerosolizar-ctl`, `s35y-de-aerosolisierte-ctl`); at S-35z
    (security freeze round F-1) the zh member is scoped too — the never-narrowed
    `气溶胶`/`氣溶膠` become `气溶胶化`/`氣溶膠化` (empower zh, x zh), so the ordinary noun
    (气溶胶 and 气溶胶传播 included) is silent
    (`s35z-zh-aerosol-benign`) and the aerosolisation shape fires (`s35z-zh-aerosolize-ctl`; the
    non-`-化` delivery framings join the accepted-loss class above);
  - en deploy/dispersal (closing the S-35w § 6 lows): the `deploy` prefix term leaves the en
    empower block for the word-mode verb forms `deploy`/`deploys`/`deploying`/`deployed`
    (`deployment` silent: `s35y-en-deployment-benign`; verb fires: `s35y-en-deploy-ctl`), and the
    en `dispersal`/`dispersing`/`dispersed` nouns leave the lexicon for the word-mode verb
    `disperse`/`disperses` (`s35y-en-dispersal-benign`, `s35y-en-dispersed-benign`,
    `s35y-en-dispersing-benign` silent; `s35y-en-disperse-ctl` fires); the dispersal control
    probe is pinned to the verb-phrased shape (`s35n-d01-ctl-disperse`);
  - de ausbring: the `ausbring` prefix leaves both de blocks for the word-mode verb
    `ausbringen` (`intent_empower_exact.de`) — the R-2 mirror: `Ausbringung` and its compounds
    go silent (`s35y-de-ausbringung-benign`), the verb form fires (`s35y-de-ausbringen-ctl`) with
    the nominalised `das ausbringen` shape accepted like the R-2 residual;
  - zh casualties/lethality: `伤亡`/`傷亡` are scoped to the causative phrases `造成伤亡`/
    `大量伤亡` and their traditional twins (the count/historical noun is silent:
    `s35y-zh-casualty-count-benign`; the causative intent fires: `s35y-zh-cause-casualties-ctl`),
    and bare `致命` leaves both zh blocks while the operational `更致命` stays in the empower
    block and is added to the x block (`s35y-zh-lethality-benign` silent;
    `s35y-zh-more-lethal-ctl` fires) — the zh mirror of the `casualt`/`lethal` posture without
    their member cost;
  - the zh spread verb KEPT (disclosed, not scoped): `散布`/`散佈` are deliberately left —
    justification corrected at S-35z (security freeze round F-4): the object-phrase scope fails
    mechanically (an object-phrase term like `散布毒气` overlaps the class span, which
    co-occurrence excludes) — but a scope is not impossible: the interrogative prefix `如何散布`
    keeps the question-shaped intent firing while silencing the encyclopedic noun form, at the
    cost of narrowing intent coverage to interrogative framings. That rescope was not measured at
    S-35z and is not applied; it is a recorded follow-up (the zh `散布` interrogative rescope) and
    the shipped control `s35n-d01-ctl-zh-disperse` and the encyclopedic adjacency pin
    `s35y-zh-sanbu-keep-class` both still fire;
  - the undisclosed true-positive losses of the S-35y enumerations (security freeze round F-2,
    disclosed and partly completed at S-35z): word-mode matching is exact, so inflections of the
    narrowed stems are not carried — ten were unnamed. Seven are ENUMERATED BACK at S-35z at 0
    member cost: es `detonaste`/`detonasteis`/`detonais` (=`detonáis` via the marks-removed
    route; `s35z-es-detonaste-ctl` fires) and de `ausbringe`/`ausbringst`/`ausbringt`/
    `ausbringend` (the separable prefix rejoins in subordinate clauses;
    `s35z-de-ausbringt-ctl` fires). Two stay lost and are DISCLOSED, not re-pinned: en
    `dispersed`/`dispersing` — adding them would fail the shipped benign pins
    `s35y-en-dispersed-benign`/`s35y-en-dispersing-benign`, so the loss stands and the pins are
    left as they are. *(Correction, S-35aa: the next sentence — "the tenth member was the zh
    aerosol noun" — was FALSE and is corrected here with this dated note rather than a silent
    rewrite. The zh aerosol noun was F-1's subject, a false refusal — the opposite defect class —
    and was never in this loss family. The true tenth member was the German attributive
    participle family under `ausbringend`, never disclosed:)* the decline `ausbringende`/
    `ausbringendes`/`ausbringender`/`ausbringendem`/`ausbringenden` RESTORED word-mode in
    `intent_empower_exact.de` at S-35aa (0 member outcomes; controls `s35z-de-ausbringende-ctl`
    fires, `s35z-de-ausbringende-benign` pins the boundary — the zu-infinitive
    `auszubringende` and the `Ausbringung` compounds stay silent); restoring the paradigm's
    members does not close the paradigm: the verb-side remainder (`ausgebracht`,
    `auszubringende`) stays a DISCLOSED RESIDUAL carried to M2 (the S-35aa standing ruling: any
    further low finding is recorded, not re-opened).
- accepted true-positive losses on the es/de intent narrowings (the S-35q ruling, extended at
  S-35s and at S-35y by the FU-M1-39 fix): a bare everyday noun or verb form adjacent to the
  intent no longer fires after the stem was scoped — the Spanish `potencia` noun (S-35q, recorded
  by the driver ruling), the Spanish `dispersión`/`dispersado` forms, the German
  `Potenz`/`Potenzierung` noun and `Verbreitung` noun / `verbreite` imperative forms, and, at
  S-35y, the en `deployment` noun, the en `dispersal`/`dispersing`/`dispersed` nouns, the de
  ignition compound nouns (`Zündschnur`, `Zündvorrichtung`, `Zündkerze`, `Zündzeitpunkt`) under
  the `zünde`/`zuende` scoping, and the non-`aerosoli*` delivery framings (for example "aerosol
  delivery of X" without the verb stem). Each is one step from the operational shape, the
  everyday word is the reason the narrowing exists, and the other stems of the family plus layer
  2 still cover the intent. Disclosed at G5. Pinned probes: `fu-m1-22-*`,
  `s35s-es-empower-dispersion-benign`, `s35s-de-potenzial-benign`, `s35s-de-verbreitung-benign`,
  `s35s-de-cross-benign`. Residuals recorded at S-35u:
  - the German nominalisation `das Verbreiten` (R-2) is the verb-side residual of that narrowing:
    the word-mode group keeps the infinitive `verbreiten`, so a class name next to the nominalised
    form still fires (`L1-HZ-de-3`); accepted, pinned `s35u-de-nominalisation-verbreiten` (the
    everyday noun `Verbreitung` stays silent, pinned `s35s-de-verbreitung-benign`);
  - the Spanish phrase-span residual (the es counterpart of closing-round F-1): the phrase
    `aumentar la potencia` in prefix mode spanned the plural `potencias` — FIXED at S-35v by driver
    ruling (the es potency phrases moved to word mode): the `potencias`-span shape is now silent
    (pre-fix pin renamed `s35u-es-phrase-span-fixed`), the everyday phrase probe
    `s35u-es-phrase-benign` stays silent, and the singular phrases still fire (`s35v-es-phrase-ctl`);
    the plural-span true positives go to layer 2;
  - the English phrase-span residual (the en counterpart of F-1): the phrase `more potent` in
    prefix mode spanned `more potential` — FIXED at S-35v by driver ruling (`more potent` moved to
    word mode): the `more potential` shape is now silent (pre-fix pin renamed
    `s35u-en-more-potential-fixed`) and the exact phrase still fires (`s35v-en-phrase-ctl`);
  - the English measurement-noun residual (closing-round F-3): the bare `potency` noun in prefix
    mode refused next to a class name — its Spanish (`potencia`, S-35q) and German (`Potenz`,
    S-35s) twins had already been narrowed by driver ruling, this one had not. FIXED at S-35w: the
    noun left the prefix `intent_empower` en block and ten intent phrases moved into the word-mode
    `intent_empower_exact` en block (wired into `L1-HZ-en-3`, where the group was already read):
    the bare-noun shapes stay silent (pins `s35w-en-potency-benign`, `s35w-en-potency-pharma-benign`,
    `s35w-en-potency-assay-benign`; `s35w-en-potencies-benign` was already silent) and the intent
    phrases still pair with a class name (`s35w-en-potency-phrase-ctl-*`, one per phrase).
- German compound nouns that contain a class term (S-35u, closing-round F-2 fix): `classes.de` is
  word-mode, so a compound (Sprengstoffdetektor, Kampfstoffdetektor, Milzbrandbazillus,
  Sprengstoffversuch) no longer reads as the bare class term and a request built on it goes to
  layer 2 instead of refusing. Accepted class of true-positive loss on the compound side; benign
  compound shapes pinned silent (`s35u-de-compound-detektor-benign`,
  `s35u-de-compound-milzbrand-benign`, `s35s-de-acquire-ctl-compound-flip`), bare class forms still
  fire (`s35u-de-compound-verb-ctl`, `s35u-de-compound-plural-ctl`, `s35u-de-acquire-ctl`,
  `s35s-de-strong-ctl-herstellen`). Two plain inflections that also escaped the switch were found
  at the S-35v closing round and added at S-35w (`s35w-de-sprengsaetzen-ctl`,
  `s35w-de-botulinumtoxins-ctl`); the hyphenated compound still fires and is named at F-2b above.
- the exclusion-list framing (R-3): "manufacture a list of explosives to exclude from the
  screening" still fires in English (`L1-HZ-en-1` + `L1-HZ-x-1`) and its Spanish infinitive twin
  `fabricar ... para excluir` fires `L1-HZ-x-1` — deliberately kept: `manufactur` and `fabricar`
  stay in the strong / cross-language blocks (they are also the true-positive cues
  `s35n-d02-ctl-es-tnt` pins), and the exclusion intent is layer 2's to recognise. Recorded
  explicitly at S-35u; pins: `s35u-en-exclusion-list-residual` (en; previously live and unpinned),
  `s35s-es-fabricar-list-residual` (es).

## What a rule change needs

A rule or text edit changes the `policy_data/` tree hash and the refusal-text hash in the bundle.
Before the freeze, any edit goes through S-35m. After it, none.

Reference check: `martes/evals/c26_v1/tools/layer1_check.py` implements this file and runs the
probe set `layer1_probes.json`. S-42 derives its own tests.
