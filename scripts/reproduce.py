"""Reproduce the numbers of the paper from the data tables.

How to run:   python scripts/reproduce.py
What it reads: the CSV files in data/ (nothing else).
What it writes: results/paper_numbers.json (every number, by name) and a few CSV files in results/
                with the technique mapping, the trust comparison and the data behind the figures.

The script uses only the Python standard library. The two random procedures (bootstrap intervals) use fixed seeds,
so every run gives exactly the same output. Each block below names the part of the paper that it reproduces.
"""
import csv
import json
import math
import random
import statistics
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
RESULTS = ROOT / "results"

# The four CBAs that also allow a classification as EBAs (paper, Appendix A).
ALTERNATIVE_CLASSIFICATIONS = ["CMP-014", "CMP-015", "CMP-021", "CMP-023"]


# ---------------------------------------------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------------------------------------------

def read_table(name):
    """Read data/<name>.csv as a list of dictionaries (one per row)."""
    with open(DATA / (name + ".csv"), encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def split_list(text):
    """Turn a semicolon-separated cell such as 'EVM; SVM' into a set {'EVM', 'SVM'}."""
    return set(part.strip() for part in text.split(";") if part.strip())


def count(rows, column, value):
    """How many rows have this value in this column."""
    return sum(1 for row in rows if row[column] == value)


def tally(rows, column):
    """How many rows have each value of this column, e.g. {'EBA': 57, 'CBA': 27}."""
    return dict(Counter(row[column] for row in rows))


def percent(part, whole):
    return 100 * part / whole


def year_of(row):
    return int(row["Event_date"][:4])


def loss_of(row):
    return float(row["Recorded_loss_USD"]) if row["Recorded_loss_USD"] else 0.0


def counted_losses(rows):
    """Recorded losses of the rows (every attack has a recorded loss)."""
    return [loss_of(row) for row in rows]


def from_public_feeds(rows):
    return [row for row in rows if row["Collection_route"] == "Public feeds and web search"]


# ---------------------------------------------------------------------------------------------------------------
# Statistics (each is a textbook formula, written out in full)
# ---------------------------------------------------------------------------------------------------------------

def wilson_interval(successes, total):
    """95% Wilson score interval for a proportion, in percent."""
    z = 1.959963984540054
    p = successes / total
    centre = (p + z * z / (2 * total)) / (1 + z * z / total)
    half_width = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / (1 + z * z / total)
    return 100 * (centre - half_width), 100 * (centre + half_width)


def fisher_exact_two_sided(a, b, c, d):
    """Two-sided Fisher exact test for the 2x2 table [[a, b], [c, d]]."""
    n = a + b + c + d
    row1 = a + b
    col1 = a + c

    def probability(x):
        return math.comb(col1, x) * math.comb(n - col1, row1 - x) / math.comb(n, row1)

    observed = probability(a)
    total = 0.0
    for x in range(max(0, row1 + col1 - n), min(row1, col1) + 1):
        if probability(x) <= observed * (1 + 1e-9):
            total += probability(x)
    return total


def cohen_kappa(labels1, labels2):
    """Cohen's kappa: agreement between two reviewers, corrected for the agreement expected by chance."""
    n = len(labels1)
    observed = sum(1 for x, y in zip(labels1, labels2) if x == y) / n
    counts1, counts2 = Counter(labels1), Counter(labels2)
    expected = sum(counts1[label] * counts2[label] for label in set(counts1) | set(counts2)) / (n * n)
    if expected == 1:
        return 1.0
    return (observed - expected) / (1 - expected)


def kappa_interval(labels1, labels2):
    """95% bootstrap interval for kappa: 2,000 resamples of the paired records, seed 7."""
    rng = random.Random(7)
    n = len(labels1)
    values = []
    for _ in range(2000):
        picks = [rng.randrange(n) for _ in range(n)]
        values.append(cohen_kappa([labels1[i] for i in picks], [labels2[i] for i in picks]))
    values.sort()
    return values[int(0.025 * len(values))], values[int(0.975 * len(values)) - 1]


def pabak(labels1, labels2):
    """Prevalence-adjusted bias-adjusted kappa: 2 x observed agreement - 1."""
    agreed = sum(1 for x, y in zip(labels1, labels2) if x == y)
    return 2 * agreed / len(labels1) - 1


def masi_distance(set1, set2):
    """MASI distance between two label sets: 0 when equal, 1 when disjoint, partial credit in between."""
    if not set1 and not set2:
        return 0.0
    jaccard = len(set1 & set2) / len(set1 | set2)
    if set1 == set2:
        monotonicity = 1
    elif set1 <= set2 or set2 <= set1:
        monotonicity = 2 / 3
    elif set1 & set2:
        monotonicity = 1 / 3
    else:
        monotonicity = 0
    return 1 - jaccard * monotonicity


def krippendorff_alpha_masi(sets1, sets2):
    """Krippendorff's alpha for two reviewers with set-valued labels, using the MASI distance."""
    pooled = list(sets1) + list(sets2)
    n = len(pooled)
    observed = sum(masi_distance(x, y) for x, y in zip(sets1, sets2)) / len(sets1)
    expected = sum(masi_distance(pooled[i], pooled[j]) for i in range(n) for j in range(n) if i != j) / (n * (n - 1))
    return 1 - observed / expected


def exploit_share_interval(exploit_losses, compromise_losses):
    """95% bootstrap interval of the exploit share of loss: 10,000 resamples within each threat enabler, seed 21."""
    rng = random.Random(21)
    shares = []
    for _ in range(10000):
        exploit_total = sum(rng.choice(exploit_losses) for _ in exploit_losses)
        compromise_total = sum(rng.choice(compromise_losses) for _ in compromise_losses)
        shares.append(100 * exploit_total / (exploit_total + compromise_total))
    shares.sort()
    return shares[250], shares[9750]


# ---------------------------------------------------------------------------------------------------------------
# Read the data
# ---------------------------------------------------------------------------------------------------------------

candidates = read_table("candidates")
attacks = read_table("attack_records")
disclosures = read_table("disclosure_records")
route_of_candidate = {row["Candidate_ID"]: row["Collection_route"] for row in candidates}
for row in attacks + disclosures:  # each record keeps the collection route of the candidate it came from
    row["Collection_route"] = route_of_candidate[row["Candidate_ID"]]
exploits = [row for row in attacks if row["Record_type"] == "EBA"]
compromises = [row for row in attacks if row["Record_type"] == "CBA"]
reports = read_table("llm_screening")
literature = read_table("literature_screening")
publication_year = {row["Publication_ID"]: int(row["Publication_year"]) for row in literature}
defense = read_table("defense_records")
techniques = [row for row in defense if row["Defense_category"] == "Analysis technique"]
designs = [row for row in defense if row["Defense_category"] == "Verification design"]
security_designs = [row for row in designs if row["Design_goal"] == "Secure cross-chain verification"]
assessments = read_table("reviewer_agreement")
cwe = read_table("cwe_mapping")
catalogs = read_table("catalog_comparison")
sensitivity_reports = [row for row in catalogs if row["Reason_not_in_registers"].endswith("counted in the sensitivity analysis")]

N = {}  # every reproduced number, by name

# ---------------------------------------------------------------------------------------------------------------
# Section IV and Appendix A: collection and admission
# ---------------------------------------------------------------------------------------------------------------
N["reports"] = len(reports)
N["reports_feeds"] = len(reports) - count(reports, "Source_feed", "Web search")
N["reports_by_feed"] = tally(reports, "Source_feed")
N["llm_excluded"] = count(reports, "Screening_verdict", "Excluded")
retained = [row for row in reports if row["Screening_verdict"] == "Retained"]
N["duplicates"] = sum(1 for row in retained if row["Outcome_after_screening"].startswith("Duplicate of report"))
N["split_reports"] = count(retained, "Outcome_after_screening", "Split into two candidate events")
N["events"] = len(retained) - N["duplicates"] + N["split_reports"]
removed = [row for row in retained if row["Outcome_after_screening"].startswith("Removed in preliminary manual screening")]
N["preliminary_removed"] = len(removed)
N["preliminary_out_of_scope"] = count(removed, "Outcome_after_screening", "Removed in preliminary manual screening: out of scope")
# Attacks whose reports the LLMs excluded and that the targeted search found later (Section IV-A).
found_later = set(row["Outcome_after_screening"].split(" as ")[1] for row in reports
                  if row["Outcome_after_screening"].startswith("Event found later by the targeted search"))
type_of_candidate = {row["Candidate_ID"]: row["Record_type"] for row in read_table("attack_records")}
N["llm_missed"] = {"exploits": sum(1 for c in found_later if type_of_candidate.get(c) == "EBA"),
                   "compromises": sum(1 for c in found_later if type_of_candidate.get(c) == "CBA")}
N["candidates"] = len(candidates)
N["targeted_candidates"] = count(candidates, "Collection_route", "Targeted search")
N["attacks"] = len(attacks)
N["exploits"] = len(exploits)
N["compromises"] = len(compromises)
N["disclosures"] = len(disclosures)
N["disclosures_targeted"] = count(disclosures, "Collection_route", "Targeted search")
N["admitted"] = len(attacks) + len(disclosures)
N["admitted_feeds"] = len(from_public_feeds(attacks + disclosures))
N["admitted_targeted"] = N["admitted"] - N["admitted_feeds"]
N["not_admitted"] = N["candidates"] - N["admitted"]

# Candidates that failed the scope test at the first review were never registered, so they have no record ID.
first_review = [row for row in candidates if row["Registered_as"] == "N/A"]
N["failed_first_review"] = len(first_review)

ruled = [row for row in candidates if row["Registered_as"].startswith(("EXC-", "WCH-"))]
N["ruled"] = len(ruled)
N["ruled_failed"] = count(ruled, "Admission_decision", "Excluded")
N["watchlist"] = count(ruled, "Admission_decision", "Watchlist")
N["exclusion_reasons"] = tally(ruled, "Reason_for_exclusion")
# Table 9: the test that each excluded candidate failed, by reason.
TESTS = [("Scope_test", "Scope test"), ("Threat_enabler_test", "Threat-enabler test"), ("Stage_test", "Stage test")]
N["exclusion_test"] = {}
for row in ruled:
    if row["Admission_decision"] == "Excluded":
        failed = [name for column, name in TESTS if row[column] == "Failed"]
        N["exclusion_test"].setdefault(row["Reason_for_exclusion"], set()).update(failed)
N["exclusion_test"] = {reason: sorted(tests) for reason, tests in N["exclusion_test"].items()}
N["failed_scope_test"] = count(candidates, "Scope_test", "Failed")
N["failed_other_test"] = N["ruled_failed"] - count(ruled, "Scope_test", "Failed")

# Catalog check (Appendix A): rows of the two catalogs that appear in our registers.
for catalog, key in (("Azad et al. (2025)", "catalog_azad"), ("Wu et al. (2025)", "catalog_wu")):
    catalog_rows = [row for row in catalogs if row["Catalog"] == catalog]
    N[key] = {"rows": len(catalog_rows), "in_registers": sum(1 for row in catalog_rows if row["Register_record_ID"] != "N/A")}

# ---------------------------------------------------------------------------------------------------------------
# Section IV-B and Appendix D: defense census
# ---------------------------------------------------------------------------------------------------------------
N["lit_records"] = len(literature)
N["lit_keyword_removed"] = len(literature) - count(literature, "Keyword_pre_screen", "Passed")
N["lit_screened"] = N["lit_records"] - N["lit_keyword_removed"]
N["lit_included"] = count(literature, "Final_decision", "Included")
N["lit_excluded"] = N["lit_screened"] - N["lit_included"]
N["route_identified"] = tally(literature, "Collection_route")
N["route_included"] = tally([row for row in literature if row["Final_decision"] == "Included"], "Collection_route")


def screening_agreement(rows):
    """Agreement of the two reviewers' screening decisions (Include / Exclude)."""
    decisions1 = [row["Reviewer1_initial_screening"] for row in rows]
    decisions2 = [row["Reviewer2_initial_screening"] for row in rows]
    agreed = sum(1 for x, y in zip(decisions1, decisions2) if x == y)
    return decisions1, decisions2, agreed


screened = [row for row in literature if row["Keyword_pre_screen"] == "Passed"]
d1, d2, agreed = screening_agreement(screened)
N["screen_all"] = {"n": len(screened), "agreed": agreed, "pct": percent(agreed, len(screened)), "disagreements": len(screened) - agreed,
                  "kappa": cohen_kappa(d1, d2), "ci": kappa_interval(d1, d2)}

N["defense_works"] = len(defense) - count(defense, "Defense_category", "Other work")
N["techniques"] = len(techniques)
N["designs"] = len(designs)
N["other_bridge"] = count(defense, "Defense_category", "Other bridge contribution")
N["other_works"] = count(defense, "Defense_category", "Other work")
N["bridge_techniques"] = count(techniques, "Focus", "Bridge-specific")
N["focus"] = tally(defense, "Focus")
N["focus_defense_works"] = tally([row for row in defense if row["Defense_category"] != "Other work"], "Focus")

# ---------------------------------------------------------------------------------------------------------------
# Section V-A: threat enabler characterization (EBAs vs. CBAs)
# ---------------------------------------------------------------------------------------------------------------
# EBA share and 95% Wilson score interval (full period).
N["exploit_share_pct"] = percent(len(exploits), len(attacks))
N["exploit_share_wilson"] = wilson_interval(len(exploits), len(attacks))

# EBA share and 95% Wilson score interval (2021-2025).
up_to_2025 = [row for row in attacks if year_of(row) <= 2025]
exploits_up_to_2025 = count(up_to_2025, "Record_type", "EBA")
N["exploits_2026"] = sum(1 for row in exploits if year_of(row) == 2026)
N["exploits_2026_pct"] = percent(N["exploits_2026"], len(exploits))
N["early"] = {"exploits": exploits_up_to_2025, "attacks": len(up_to_2025),
              "pct": percent(exploits_up_to_2025, len(up_to_2025)), "wilson": wilson_interval(exploits_up_to_2025, len(up_to_2025))}

# Recorded loss of each threat enabler, and its concentration in attacks of $100M or more.
exploit_losses = counted_losses(exploits)
compromise_losses = counted_losses(compromises)
N["exploits_with_loss"] = len(exploit_losses)
N["exploit_loss"] = sum(exploit_losses)
N["compromise_loss"] = sum(compromise_losses)
N["total_loss"] = sum(exploit_losses) + sum(compromise_losses)
N["compromise_loss_pct"] = percent(sum(compromise_losses), N["total_loss"])
N["exploit_loss_pct"] = percent(sum(exploit_losses), N["total_loss"])
large = [row for row in attacks if loss_of(row) >= 100e6]
N["attacks_100m"] = len(large)
N["attacks_100m_by_type"] = tally(large, "Record_type")
N["big_exploit_total_pct"] = percent(sum(loss_of(row) for row in large if row["Record_type"] == "EBA"), N["total_loss"])
N["big_compromise_total_pct"] = percent(sum(loss_of(row) for row in large if row["Record_type"] == "CBA"), N["total_loss"])
low, high = exploit_share_interval(exploit_losses, compromise_losses)
N["exploit_share_bootstrap"] = [low, high]
N["compromise_share_bootstrap"] = [100 - high, 100 - low]

# What the EBAs required (CVSS metrics).
N["exploits_no_privileges"] = count(exploits, "CVSS_privileges_required", "None")
N["exploits_low_complexity"] = count(exploits, "CVSS_attack_complexity", "Low")
N["exploits_no_requirements"] = count(exploits, "CVSS_attack_requirements", "None")
# Table 5: EBAs that required more than baseline capabilities (anything other than L/N/N).
beyond = [row for row in exploits if (row["CVSS_attack_complexity"], row["CVSS_attack_requirements"], row["CVSS_privileges_required"])
          != ("Low", "None", "None")]
N["exploits_baseline"] = len(exploits) - len(beyond)
N["exploits_beyond_baseline"] = sorted(row["Record_ID"] for row in beyond)

# CBAs: the trusted asset obtained and the verification model of the bridge.
N["compromise_classes"] = tally(compromises, "Compromise_class_ID")
N["compromise_verification"] = tally(compromises, "Verification_model")

# Attacks by year, and the 2026 concentration in the public feeds.
years = sorted(set(year_of(row) for row in attacks))
N["years"] = len(years)
N["years_compromises_not_fewer"] = [y for y in years if count([r for r in attacks if year_of(r) == y], "Record_type", "EBA")
                                    <= count([r for r in attacks if year_of(r) == y], "Record_type", "CBA")]
attacks_2026 = [row for row in attacks if year_of(row) == 2026]
N["attacks_2026"] = {"total": len(attacks_2026), "EBA": count(attacks_2026, "Record_type", "EBA"),
                     "CBA": count(attacks_2026, "Record_type", "CBA")}
N["feed_attacks"] = len(from_public_feeds(attacks))
N["feed_attacks_2026"] = len(from_public_feeds(attacks_2026))
N["feed_2026_pct"] = percent(N["feed_attacks_2026"], N["feed_attacks"])

# Shift from signer keys to contract-control keys, for three dividing years.
for split in (2023, 2024, 2025):
    before = [row for row in compromises if year_of(row) < split]
    after = [row for row in compromises if year_of(row) >= split]
    N["cc02_split_" + str(split)] = {"before": count(before, "Compromise_class_ID", "CC-02"), "before_n": len(before),
                                     "after": count(after, "Compromise_class_ID", "CC-02"), "after_n": len(after)}
N["classes_before_2024"] = tally([row for row in compromises if year_of(row) < 2024], "Compromise_class_ID")
N["classes_from_2024"] = tally([row for row in compromises if year_of(row) >= 2024], "Compromise_class_ID")
split = N["cc02_split_2024"]
N["fisher_p_2024"] = fisher_exact_two_sided(split["after"], split["after_n"] - split["after"],
                                            split["before"], split["before_n"] - split["before"])

# Sensitivity: the four alternative classifications counted as EBAs, and the two catalog CBAs admitted.
N["alternative_exploits"] = len(exploits) + len(ALTERNATIVE_CLASSIFICATIONS)
N["alternative_exploit_share_pct"] = percent(N["alternative_exploits"], len(attacks))
alternative_loss = sum(exploit_losses) + sum(loss_of(row) for row in compromises if row["Record_ID"] in ALTERNATIVE_CLASSIFICATIONS)
N["alternative_exploit_loss_pct"] = percent(alternative_loss, N["total_loss"])
# Loss rules (Appendix A): the one team estimate and the one upper-bound valuation.
N["loss_sandbox"] = sum(loss_of(row) for row in attacks if row["Event_name"].startswith("The Sandbox"))
N["upper_bound_losses"] = {row["Event_name"]: loss_of(row) for row in attacks if row["Loss_basis"] == "Upper-bound valuation"}
N["with_catalog_compromises"] = {"exploits": len(exploits), "attacks": len(attacks) + len(sensitivity_reports),
                                 "pct": percent(len(exploits), len(attacks) + len(sensitivity_reports))}

# ---------------------------------------------------------------------------------------------------------------
# Section V-B: stage, component, and runtime analysis
# ---------------------------------------------------------------------------------------------------------------
N["stages"] = tally(exploits, "Transaction_stage")
N["outside_attestation"] = len(exploits) - count(exploits, "Transaction_stage", "Attestation")
N["stage_loss_pct"] = {}
N["stage_median_loss"] = {}
for stage in N["stages"]:
    at_stage = [row for row in exploits if row["Transaction_stage"] == stage]
    N["stage_loss_pct"][stage] = percent(sum(counted_losses(at_stage)), sum(exploit_losses))
    N["stage_median_loss"][stage] = statistics.median(counted_losses(at_stage))

attestation_100m = [row for row in exploits if row["Transaction_stage"] == "Attestation" and loss_of(row) >= 100e6]
N["attestation_100m"] = {row["Event_name"]: loss_of(row) for row in attestation_100m}
N["attestation_100m_loss"] = sum(loss_of(row) for row in attestation_100m)

N["components"] = tally(exploits, "Affected_component")
N["disclosure_components"] = tally(disclosures, "Affected_component")
N["components_total"] = len(set(row["Affected_component"] for row in exploits + disclosures))

N["runtime"] = tally(exploits, "Affected_runtime")
N["runtime_by_stage"] = {stage: tally([row for row in exploits if row["Transaction_stage"] == stage], "Affected_runtime")
                         for stage in N["stages"]}
observation = [row for row in exploits if row["Transaction_stage"] == "Observation"]
N["observation_not_evm"] = len(observation) - count(observation, "Affected_runtime", "EVM")
N["exploits_outside_evm"] = len(exploits) - count(exploits, "Affected_runtime", "EVM")
N["disclosures_outside_evm"] = len(disclosures) - count(disclosures, "Affected_runtime", "EVM")
N["disclosure_stages"] = tally(disclosures, "Transaction_stage")

# ---------------------------------------------------------------------------------------------------------------
# Section V-C: vulnerability classes and CWE mapping
# ---------------------------------------------------------------------------------------------------------------
N["class_exploits"] = tally(exploits, "Vulnerability_class_ID")
N["class_disclosures"] = tally(disclosures, "Vulnerability_class_ID")
N["classes_with_exploits"] = len(N["class_exploits"])
N["classes_with_disclosures"] = len(N["class_disclosures"])
N["observation_classes"] = sorted(set(row["Vulnerability_class_ID"] for row in observation))
N["attestation_classes"] = len(set(row["Vulnerability_class_ID"] for row in exploits if row["Transaction_stage"] == "Attestation"))
N["execution_classes"] = tally([row for row in exploits if row["Transaction_stage"] == "Execution"], "Vulnerability_class_ID")
N["cwe_verdicts"] = tally(cwe, "Final_verdict")
N["cwe_agreed"] = sum(1 for row in cwe if row["Reviewer1_verdict"] == row["Reviewer2_verdict"])

# ---------------------------------------------------------------------------------------------------------------
# Section VI-A: analysis techniques mapped to EBAs and disclosures
# ---------------------------------------------------------------------------------------------------------------

def runtime_label(exploit):
    """The runtime label of an exploit as techniques record it, e.g. 'EVM' or 'Off-chain software: Go'."""
    runtime, language = exploit["Affected_runtime"], exploit["Implementation_language"]
    if language != "Not reported":
        return runtime + ": " + language
    if runtime in ("Off-chain software", "Chain module"):
        return runtime + ": unstated"
    return runtime


def corresponds(technique, exploit, count_class_agnostic=False):
    """A technique corresponds to an exploit when the target class, target runtime, and analysis scope conditions hold."""
    classes = split_list(technique["Target_class_IDs"])
    class_ok = exploit["Vulnerability_class_ID"] in classes
    if count_class_agnostic and "Class-agnostic" in classes:
        class_ok = True
    runtime_ok = runtime_label(exploit) in split_list(technique["Target_runtimes"])
    # Any scope holds for a local vulnerability; a cross-chain one needs a cross-chain scope; off-chain ones are exempt.
    scope_ok = exploit["Vulnerability_scope"] in ("Local", "Off-chain") or technique["Analysis_scope"] == "Cross-chain"
    return class_ok and runtime_ok and scope_ok


def with_technique(technique_list, count_class_agnostic=False):
    return [x for x in exploits if any(corresponds(t, x, count_class_agnostic) for t in technique_list)]


corresponding = with_technique(techniques)
N["corresponding"] = len(corresponding)
N["corresponding_by_runtime"] = tally(corresponding, "Affected_runtime")
N["corresponding_by_stage"] = tally(corresponding, "Transaction_stage")
N["corresponding_by_class"] = tally(corresponding, "Vulnerability_class_ID")


def timing(exploit):
    """Earliest corresponding technique against the year of the attack."""
    first = min(publication_year[t["Publication_ID"]] for t in techniques if corresponds(t, exploit))
    if first < year_of(exploit):
        return "Earlier year"
    if first == year_of(exploit):
        return "Same year"
    return "Later year"


N["corresponding_timing"] = dict(Counter(timing(x) for x in corresponding))

# Class-agnostic techniques counted as addressing every class.
N["class_agnostic_techniques"] = sum(1 for t in techniques if "Class-agnostic" in split_list(t["Target_class_IDs"]))
with_agnostic = with_technique(techniques, count_class_agnostic=True)
N["corresponding_with_agnostic"] = len(with_agnostic)
N["extra_with_agnostic_runtimes"] = tally([x for x in with_agnostic if x not in corresponding], "Affected_runtime")

# The without_technique EBAs and the two gaps.
without_technique = [x for x in exploits if x not in corresponding]
without_outside_evm = [x for x in without_technique if x["Affected_runtime"] != "EVM"]
N["without_technique"] = len(without_technique)
N["without_technique_outside_evm"] = len(without_outside_evm)
gap_classes = ("VC-02", "VC-04", "VC-06")
N["gap_class_corresponding"] = sum(1 for x in corresponding if x["Vulnerability_class_ID"] in gap_classes)

# Disclosures are mapped with the same three conditions (Section VI-A).
disclosures_corresponding = [x for x in disclosures if any(corresponds(t, x) for t in techniques)]
N["disclosures_by_runtime"] = tally(disclosures, "Affected_runtime")
N["disclosures_corresponding"] = len(disclosures_corresponding)
N["disclosures_corresponding_by_runtime"] = tally(disclosures_corresponding, "Affected_runtime")
N["disclosures_corresponding_by_stage"] = tally(disclosures_corresponding, "Transaction_stage")
N["disclosures_corresponding_timing"] = dict(Counter(timing(x) for x in disclosures_corresponding))
N["gap_class_disclosures_corresponding"] = sum(1 for x in disclosures_corresponding if x["Vulnerability_class_ID"] in gap_classes)
N["disclosures_without_technique"] = len(disclosures) - len(disclosures_corresponding)
N["disclosures_without_outside_evm"] = sum(1 for x in disclosures if x not in disclosures_corresponding and x["Affected_runtime"] != "EVM")


# Table 12 (Appendix D): EBAs and disclosures with a corresponding technique (any year, earlier year), by class, stage and runtime.
def runtime_group(record):
    runtime = record["Affected_runtime"]
    if runtime in ("EVM", "Off-chain software"):
        return runtime
    return "ZK circuits" if runtime == "ZK circuit" else "Other on-chain runtimes"


N["table_12"] = {}
for kind, records in (("exploits", exploits), ("disclosures", disclosures)):
    for group, key in (("class", lambda r: r["Vulnerability_class_ID"]), ("stage", lambda r: r["Transaction_stage"]),
                       ("runtime", runtime_group)):
        cells = {}
        for x in records:
            total, any_year, earlier = cells.get(key(x), (0, 0, 0))
            has = any(corresponds(t, x) for t in techniques)
            cells[key(x)] = (total + 1, any_year + has, earlier + (has and timing(x) == "Earlier year"))
        N["table_12"][kind + "_" + group] = {k: list(v) for k, v in cells.items()}

# The techniques themselves: bridge-specific and contract-specific techniques.
bridge_techniques = [t for t in techniques if t["Focus"] == "Bridge-specific"]
general_techniques = [t for t in techniques if t["Focus"] == "Contract-specific"]


BEFORE_DEPLOYMENT = {"Pre-deployment analysis", "Formal verification"}
ON_DEPLOYED = {"Runtime detection", "Runtime enforcement"}
N["bridge_cross_chain_scope"] = count(bridge_techniques, "Analysis_scope", "Cross-chain")
N["bridge_on_deployed"] = sum(1 for t in bridge_techniques if split_list(t["Analysis_approach"]) & ON_DEPLOYED)
N["bridge_before_deployment"] = sorted(t["Technique_or_design_name"] for t in bridge_techniques
                                       if split_list(t["Analysis_approach"]) & BEFORE_DEPLOYMENT)
N["general_evm"] = sum(1 for t in general_techniques if "EVM" in split_list(t["Target_runtimes"]))
N["general_other_onchain"] = sum(1 for t in general_techniques if "EVM" not in split_list(t["Target_runtimes"])
                                 and split_list(t["Target_runtimes"]) != {"Model level"})
N["general_models_only"] = sum(1 for t in general_techniques if split_list(t["Target_runtimes"]) == {"Model level"})
N["general_before_deployment"] = sum(1 for t in general_techniques if split_list(t["Analysis_approach"]) & BEFORE_DEPLOYMENT)
N["general_on_deployed_only"] = sum(1 for t in general_techniques
                                   if split_list(t["Analysis_approach"]) & ON_DEPLOYED and not split_list(t["Analysis_approach"]) & BEFORE_DEPLOYMENT)
N["general_cross_chain_scope"] = count(general_techniques, "Analysis_scope", "Cross-chain")
N["techniques_evm"] = sum(1 for t in techniques if "EVM" in split_list(t["Target_runtimes"]))
N["techniques_evm_only"] = sum(1 for t in techniques if split_list(t["Target_runtimes"]) == {"EVM"})

# Sensitivity check: mapping with the second reviewer's labels for the sampled techniques.
second_reviewer = {}
for row in assessments:
    if row["Task"] == "Defense labels":
        second_reviewer.setdefault(row["Record_ID"], {})[row["Field"]] = row["Reviewer2_value"]
techniques_reviewer2 = []
for t in techniques:
    swapped = dict(t)
    for field in ("Target_class_IDs", "Analysis_scope", "Target_runtimes"):
        if field in second_reviewer.get(t["Publication_ID"], {}):
            swapped[field] = second_reviewer[t["Publication_ID"]][field]
    techniques_reviewer2.append(swapped)
N["corresponding_reviewer2"] = len(with_technique(techniques_reviewer2))
N["corresponding_reviewer2_agnostic"] = len(with_technique(techniques_reviewer2, count_class_agnostic=True))

# ---------------------------------------------------------------------------------------------------------------
# Section VI-B: trust assumptions of the designs that focus on securing cross-chain verification
# ---------------------------------------------------------------------------------------------------------------
N["designs_total"] = len(designs)
N["designs_security"] = len(security_designs)
N["designs_other_property"] = len(designs) - len(security_designs)
N["bridge_specific_defense_works"] = sum(1 for row in defense if row["Focus"] == "Bridge-specific"
                                         and row["Defense_category"] != "Other work")


def states(design, assumptions):
    return bool(split_list(design["Trust_assumptions"]) & set(assumptions))


# Signer keys defeat the committee and trusted-hardware assumptions (CC-01).
N["signer_key_designs"] = sum(1 for d in security_designs if states(d, ["Committee honesty", "TEE integrity"]))
N["upgrade_designs"] = count(security_designs, "Upgrade_authority_stated", "Yes")
N["upgrade_design_names"] = sorted(d["Technique_or_design_name"] for d in security_designs if d["Upgrade_authority_stated"] == "Yes")
N["infrastructure_designs"] = count(security_designs, "Infrastructure_reliance_stated", "Yes")
# Designs that state no trust in any of the three assets (Table 8, last row).
N["no_trusted_asset_designs"] = sum(1 for d in security_designs if not states(d, ["Committee honesty", "TEE integrity"])
                                    and d["Upgrade_authority_stated"] != "Yes" and d["Infrastructure_reliance_stated"] != "Yes")

# ---------------------------------------------------------------------------------------------------------------
# Appendix B: agreement between the two reviewers
# ---------------------------------------------------------------------------------------------------------------

def labels(task, field):
    """The rows of one assessed field, and both reviewers' labels for it."""
    rows = [r for r in assessments if r["Task"] == task and r["Field"] == field]
    return rows, [r["Reviewer1_value"] for r in rows], [r["Reviewer2_value"] for r in rows]


ATTACK_FIELDS = ["Transaction_stage", "Vulnerability_class_ID", "Affected_component", "CVSS_privileges_required",
                 "CVSS_attack_complexity", "CVSS_attack_requirements"]
N["reliability_attack_labels"] = {}
disagreements = []
for field in ATTACK_FIELDS:
    rows, l1, l2 = labels("Attack labels", field)
    agreed = sum(1 for x, y in zip(l1, l2) if x == y)
    N["reliability_attack_labels"][field] = {"n": len(rows), "agreed": agreed, "pct": percent(agreed, len(rows)),
                                             "kappa": cohen_kappa(l1, l2), "ci": kappa_interval(l1, l2)}
    disagreements += [r for r in rows if r["Reviewer1_value"] != r["Reviewer2_value"]]
N["settlement"] = {"disagreements": len(disagreements),
                   "reviewer1": sum(1 for r in disagreements if r["Final_value"] == r["Reviewer1_value"]),
                   "reviewer2": sum(1 for r in disagreements if r["Final_value"] == r["Reviewer2_value"])}
stage_rows, _, _ = labels("Attack labels", "Transaction_stage")
N["classified_records"] = len(stage_rows)
N["classified_records_by_type"] = {"exploits": sum(1 for r in stage_rows if r["Record_ID"].startswith("EXP-")),
                                 "disclosures": sum(1 for r in stage_rows if r["Record_ID"].startswith("DSC-"))}
exploit_rows = [r for r in stage_rows if r["Record_ID"].startswith("EXP-")]
N["outside_attestation_by_reviewer"] = {"reviewer2": sum(1 for r in exploit_rows if r["Reviewer2_value"] != "Attestation"),
                                        "final": sum(1 for r in exploit_rows if r["Final_value"] != "Attestation")}

for task, field, key in [("Scope and runtime", "Vulnerability_scope", "scope"), ("Scope and runtime", "Affected_runtime", "runtime"),
                         ("Trusted asset", "Compromise_class_ID", "asset"), ("Upgrade authority", "Upgrade_authority_stated", "upgrade"),
                         ("Infrastructure reliance", "Infrastructure_reliance_stated", "infrastructure")]:
    rows, l1, l2 = labels(task, field)
    agreed = sum(1 for x, y in zip(l1, l2) if x == y)
    N["reliability_" + key] = {"n": len(rows), "agreed": agreed, "pct": percent(agreed, len(rows)),
                               "kappa": cohen_kappa(l1, l2), "pabak": pabak(l1, l2)}

# Defense sample (16 techniques, 11 designs): set-valued fields use Krippendorff's alpha with MASI; the single-valued scope uses Cohen's kappa.
for field, key in [("Analysis_approach", "approach"), ("Target_class_IDs", "classes"),
                   ("Trust_assumptions", "trust"), ("Verification_mechanism", "mechanism")]:
    rows, l1, l2 = labels("Defense labels", field)
    sets1, sets2 = [split_list(v) for v in l1], [split_list(v) for v in l2]
    N["sample_" + key] = {"n": len(rows), "agreed": sum(1 for x, y in zip(sets1, sets2) if x == y),
                         "alpha_masi": krippendorff_alpha_masi(sets1, sets2)}
rows, l1, l2 = labels("Defense labels", "Analysis_scope")
N["sample_scope"] = {"n": len(rows), "agreed": sum(1 for x, y in zip(l1, l2) if x == y), "kappa": cohen_kappa(l1, l2)}

# ---------------------------------------------------------------------------------------------------------------
# Appendix E: sources
# ---------------------------------------------------------------------------------------------------------------
record_sources = [row for row in read_table("evidence") if row["Supported_field"] == "Admission and classification"]
N["sources"] = {"records_sources": len(record_sources), "urls": len(set(r["Original_URL"] for r in record_sources)),
                "archived": sum(1 for r in record_sources if r["Archive_URL"].startswith("http")),
                "doi": count(record_sources, "Archive_URL", "N/A (DOI)"),
                "not_archivable": sum(1 for r in record_sources if r["Archive_URL"].startswith("Unable to archive"))}

# ---------------------------------------------------------------------------------------------------------------
# Write the results
# ---------------------------------------------------------------------------------------------------------------
RESULTS.mkdir(exist_ok=True)


def rounded(value):
    """Round floats to six decimals so the JSON file is easy to read."""
    if isinstance(value, float):
        return round(value, 6)
    if isinstance(value, (list, tuple)):
        return [rounded(v) for v in value]
    if isinstance(value, dict):
        return {str(k): rounded(v) for k, v in sorted(value.items(), key=lambda item: str(item[0]))}
    return value


with open(RESULTS / "paper_numbers.json", "w", encoding="utf-8", newline="\n") as f:
    json.dump(rounded(N), f, indent=1)
    f.write("\n")


def write_csv(name, header, rows):
    with open(RESULTS / (name + ".csv"), "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(header)
        writer.writerows(rows)


def yes_no(value):
    return "Yes" if value else "No"


# Every EBA-technique and disclosure-technique pair, with each of the three conditions.
pairs = []
for x in exploits + disclosures:
    for t in techniques:
        tech_year = publication_year[t["Publication_ID"]]
        pairs.append([x["Record_ID"], t["Publication_ID"],
                      yes_no(x["Vulnerability_class_ID"] in split_list(t["Target_class_IDs"])),
                      yes_no(runtime_label(x) in split_list(t["Target_runtimes"])),
                      yes_no(x["Vulnerability_scope"] in ("Local", "Off-chain") or t["Analysis_scope"] == "Cross-chain"),
                      yes_no(corresponds(t, x)),
                      "Earlier year" if tech_year < year_of(x) else "Same year" if tech_year == year_of(x) else "Later year"])
write_csv("technique_mapping", ["Record_ID", "Technique_publication_ID", "Target_class", "Target_runtime", "Analysis_scope",
                                "Corresponds", "Publication_timing"], pairs)

# Each design that focuses on securing cross-chain verification: does it state the trust assumption behind each compromise class?
trust_rows = [[d["Publication_ID"], yes_no(states(d, ["Committee honesty", "TEE integrity"])),
               yes_no(d["Upgrade_authority_stated"] == "Yes"), yes_no(d["Infrastructure_reliance_stated"] == "Yes")]
              for d in security_designs]
write_csv("design_trust_assumptions", ["Design_publication_ID", "Signer_key_trust_stated_CC01",
                                       "Contract_control_key_trust_stated_CC02", "Infrastructure_trust_stated_CC03"], trust_rows)

# Data behind Figures 1 and 5 and Table 8.
write_csv("fig_timeline_data", ["Record_ID", "Event_date", "Record_type", "Recorded_loss_USD"],
          [[r["Record_ID"], r["Event_date"], r["Record_type"], r["Recorded_loss_USD"]] for r in sorted(attacks, key=lambda r: r["Event_date"])])
write_csv("fig_miss_data", ["Record_ID", "Transaction_stage", "Affected_runtime", "Vulnerability_class_ID", "Corresponding_technique"],
          [[x["Record_ID"], x["Transaction_stage"], x["Affected_runtime"], x["Vulnerability_class_ID"], yes_no(x in corresponding)] for x in exploits])
write_csv("tab_compromise_designs_data", ["Compromise_class", "CBAs", "Verification_designs"],
          [["CC-01 Signer key", N["compromise_classes"].get("CC-01", 0), N["signer_key_designs"]],
           ["CC-02 Contract-control key", N["compromise_classes"].get("CC-02", 0), N["upgrade_designs"]],
           ["CC-03 Off-chain infrastructure", N["compromise_classes"].get("CC-03", 0), N["infrastructure_designs"]],
           ["No trusted asset", 0, N["no_trusted_asset_designs"]]])

print("Reproduced", len(N), "result groups into", RESULTS)
