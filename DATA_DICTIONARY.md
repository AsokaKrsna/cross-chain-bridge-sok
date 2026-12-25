# Data Dictionary

This document defines every table, column, and controlled value in the artifact. Terminology, section numbers, and table numbers match the accompanying manuscript.

## Conventions

**Identifiers.** Each identifier carries a prefix indicating its record type:

| Prefix | Record Type |
|:--|:--|
| `RAW-` | Report collected from public feeds or web search |
| `CAN-` | Candidate event entering the admission tests |
| `EXP-`, `CMP-`, `DSC-` | Admitted exploitation-based attack (EBA), compromise-based attack (CBA), or disclosure |
| `EXC-`, `WCH-` | Candidate excluded or placed on the watchlist after admission testing |
| `XCL-` | Publication identified in the defense literature search |
| `VC-`, `CC-` | Vulnerability class or compromise class defined in Table 2 |
| `EVD-` | Supporting source entry in the evidence register |

**Missing values.** Text fields are never left blank. Four standard tokens indicate missing or non-applicable entries:

- `N/A`: the field does not apply to the record.
- `Not reported`: no supporting source reports the value.
- `Not assessed`: the field was not evaluated for the record (such as a subsequent test after an earlier test failed).
- `Unresolved`: available evidence is insufficient to settle the value.

Empty numeric cells indicate unrecorded values. Undated records contain `Not reported` in the date column and `N/A` in `Date_precision`.

**Multi-valued cells.** Multiple values within a single cell are separated by semicolons (for example, `EVM; Hyperledger Fabric`).

**Dates and monetary values.** Dates follow ISO format (`YYYY-MM-DD`), or `YYYY-MM` when sources specify only the month, as indicated by `Date_precision`. Monetary amounts are recorded in US dollars without formatting separators.

---

## llm_screening.csv

Contains all 1,303 reports collected from public feeds and web search (Section IV-A).

| Column | Description |
|:--|:--|
| `Report_ID` | Unique report identifier (`RAW-`). |
| `Report_title` | Original report title as collected. |
| `Source_feed` | Source of the report: `DeFiLlama Hacks Dataset`, `Rekt News Leaderboard`, `SlowMist Hacked (Bridge Category)`, `Immunefi Bug Bounty Reviews`, or `Web search`. |
| `Reported_date`, `Date_precision` | Event date reported by the feed and its precision. |
| `Original_URL` | Source URL of the report. |
| `LLM1_GPT-5.3_verdict`, `LLM2_Claude-Opus-4.6_verdict`, `LLM3_Gemini-3.1-Pro_verdict` | Independent relevance verdict of each LLM: `In scope`, `Borderline`, or `Out of scope`. |
| `Screening_verdict` | `Excluded` when all three LLMs returned `Out of scope`, and `Retained` otherwise. |
| `Outcome_after_screening` | Disposition of each retained report: `Became a candidate event`, `Split into two candidate events`, `Duplicate of report RAW-`, or `Removed in preliminary manual screening: out of scope`, or `Removed in preliminary manual screening: operational failure without an attack`. Excluded reports record `Duplicate of report RAW-` if another report of the same event was retained, `Event found later by the targeted search as CAN-` if recovered via targeted search, and `N/A` otherwise. |

## candidates.csv

Contains all 253 candidate events from both collection routes (Section IV-A, Appendix A, Table 9).

| Column | Description |
|:--|:--|
| `Candidate_ID` | Unique candidate identifier (`CAN-`). |
| `Event_name_or_report_title` | Event name (or original report title for candidates excluded at initial scope review). |
| `Event_date`, `Date_precision` | Event date and its precision. |
| `Collection_route` | `Public feeds and web search` or `Targeted search`. |
| `Source_feed` | Specific feed or targeted-search channel that identified the candidate. |
| `Report_ID` | Corresponding `RAW-` identifier in `llm_screening.csv` (`N/A` for targeted search). |
| `Scope_test` | Outcome of the scope test: `Passed`, `Failed`, or `Unresolved`. |
| `Threat_enabler_test` | Outcome of the threat-enabler test. For disclosures, the test is applied to the EBA that the disclosed vulnerability would have allowed (Section IV-A). |
| `Stage_test` | Outcome of the stage test (`N/A` for CBAs, which defeat no bridge check). |
| `Admission_decision` | `Attack`, `Disclosure`, `Excluded`, or `Watchlist` (insufficient evidence to settle a test). |
| `Registered_as` | Assigned register identifier (`EXP-`, `CMP-`, `DSC-`, `EXC-`, or `WCH-`), or `N/A` for candidates excluded at initial scope review. |
| `Reason_for_exclusion` | Exclusion or watchlist category matching Table 9. |
| `Exclusion_rationale` | Supplemental explanation where needed, or `N/A`. |

## attack_records.csv

Contains all 84 admitted attacks, comprising 57 EBAs and 27 CBAs (Sections III and V, Table 3). EBA-specific fields are `N/A` for CBAs, and the CBA-specific field is `N/A` for EBAs.

| Column | Description |
|:--|:--|
| `Record_ID` | Paper identifier (`EXP-` for EBA, `CMP-` for CBA). |
| `Candidate_ID` | Corresponding candidate identifier in `candidates.csv`. |
| `Event_name`, `Event_date`, `Date_precision` | Attack name, date, and date precision. |
| `Record_type` | `EBA` (exploitation-based attack) or `CBA` (compromise-based attack) (Section I). |
| `Vulnerability_class_ID` | Vulnerability class of an EBA (`VC-01` to `VC-11`). |
| `Compromise_class_ID` | Trusted asset obtained in a CBA: `CC-01` (signer key), `CC-02` (contract-control key), or `CC-03` (off-chain infrastructure). |
| `Transaction_stage` | Stage of the defeated check: `Observation`, `Attestation`, or `Execution` (Section III-A). |
| `Affected_component` | Vulnerable bridge component: `Deposit contract or observer`, `Off-chain relayer`, `Signature or threshold verification`, `Proof verification`, `Message attestation`, `Cryptographic primitive`, `Mint or release contract`, `Approval and external-call handling`, `Accounting logic`, or `Upgrade management` (Table 3). |
| `Affected_runtime` | Execution runtime of the vulnerable component: `EVM`, `Off-chain software`, `Chain module`, `SVM`, `CosmWasm`, or `Cardano` (disclosures additionally include `NEAR`, `Move`, and `ZK circuit`; Tables 3 and 4). |
| `Implementation_language` | Implementation language of off-chain software or chain modules where reported, used in evaluating the target runtime condition (Section VI-A). |
| `Vulnerability_scope` | `Local` (single-chain state suffices to verify the violated property), `Cross-chain` (state from both chains is required), or `Off-chain` (Section VI-A). |
| `Verification_model` | `Externally verified`, `Natively verified`, `Optimistically verified`, or `Hash-time-locked swap` (Section III-A). |
| `Custody_model` | `Lock-and-mint`, `Liquidity pool`, or `ZK rollup` (Section III-A). |
| `Recorded_loss_USD` | Recorded loss in US dollars under the valuation rules in Appendix A (post-attack recoveries are not deducted). |
| `Loss_basis` | `Realized`, `Upper-bound valuation` (Wanchain only; Appendix A), or `No loss`. |
| `CVSS_attack_complexity`, `CVSS_attack_requirements`, `CVSS_privileges_required` | Three CVSS v4.0 exploitability metrics characterizing required capabilities (Section III-B, Table 5). No composite CVSS scores are computed. |
| `Classification_rationale` | Justification for the assigned type, class, and stage. |

**Borderline classifications.** Four CBAs lie on the boundary between EBAs and CBAs (Appendix A): `CMP-014` (Force), `CMP-015` (Shibarium), `CMP-021` (Kelp DAO, rsETH), and `CMP-023` (Adshares, wADS). All four are classified as CBAs because the attacker required unauthorized control of a trusted asset. `scripts/reproduce.py` defines these four identifiers in `ALTERNATIVE_CLASSIFICATIONS` and computes the sensitivity shares if they are reclassified as EBAs (Appendix A).

## disclosure_records.csv

Contains all 23 admitted disclosures (Table 4). A disclosure is a vulnerability that was reachable in production and reported prior to exploitation, resulting in no loss. Columns match `attack_records.csv` (omitting record type, loss, and compromise fields). Each disclosure is assigned the stage, component, and runtime of the EBA that the vulnerability would have allowed (Section V-B) and is mapped to analysis techniques under the same three conditions as EBAs (Section VI-A, Table 12).

## literature_screening.csv

Contains all 947 publication records identified for the defense census (Section IV-B, Appendix D).

| Column | Description |
|:--|:--|
| `Publication_ID` | Unique publication identifier (`XCL-`). |
| `Title`, `Authors`, `Publication_year`, `Publication_URL` | Bibliographic metadata (using DOI URLs where available). |
| `Collection_route` | `Bridge-security query`, `Smart-contract security query`, `Prior-study references`, or `Snowballing`. |
| `Keyword_pre_screen` | `Passed`, or `Excluded` with the matching off-domain filter rule. |
| `Reviewer1_initial_screening`, `Reviewer1_reason` | Independent title-and-abstract decision of Reviewer 1 (`Included` or `Excluded`) and exclusion reason (`N/A` if removed by keyword pre-screening). |
| `Reviewer2_initial_screening`, `Reviewer2_reason` | Corresponding independent screening decision and reason of Reviewer 2. |
| `Final_decision`, `Final_reason` | Resolved final screening decision and reason. |
| `Duplicate_of_publication_ID` | Retained identifier for duplicate records. |

## defense_records.csv

Contains all 305 included works in the defense census (Sections IV-B and VI, Appendix D). Technique-specific columns apply to analysis techniques and design-specific columns apply to verification designs; non-applicable fields are `N/A`.

| Column | Description |
|:--|:--|
| `Publication_ID` | Publication identifier (`XCL-`). |
| `Technique_or_design_name` | Name of the technique or design, or first author and publication year. |
| `Defense_category` | `Analysis technique`, `Verification design`, `Other bridge contribution`, or `Other work`. |
| `Focus` | `Bridge-specific` (cross-chain bridges or cross-chain communication), `Contract-specific` (smart-contract security without a cross-chain setting), or `Neither` (Section IV-B). |
| `Analysis_approach` | `Pre-deployment analysis`, `Formal verification`, `Runtime detection`, `Runtime enforcement`, or `Enabler (data or tracing infrastructure)`. |
| `Target_class_IDs` | Addressed vulnerability classes (`VC-01` to `VC-11`), `Class-agnostic` (no specific class stated), or `Other` (vulnerability types outside the taxonomy, such as reentrancy). |
| `Target_runtimes` | Execution runtimes analyzed in the evaluation (including implementation languages for off-chain software and chain modules, or `Model level` for formal models only). |
| `Analysis_scope` | `Single contract`, `Multiple contracts, single chain`, or `Cross-chain`. |
| `Evaluation_evidence` | `Formal proof`, `Synthetic or benchmark code`, `Real non-bridge code`, or `Real bridge code or attacks`. |
| `Verification_mechanism` | Message verification mechanism (such as signing committee, light client, validity proof, fraud proof, or hash-time-locked swap). |
| `Design_goal` | `Secure cross-chain verification` or `Other property` (such as privacy, fairness, or performance). |
| `Trust_assumptions` | Explicit trust assumptions stated by the design (such as committee honesty or source-chain consensus). |
| `Upgrade_authority_stated`, `Infrastructure_reliance_stated` | For the 41 security-focused verification designs, whether the publication states upgrade/administrator authority or reliance on trusted off-chain infrastructure (Section VI-B). |

## taxonomy.csv

Contains all 14 taxonomy classes (11 vulnerability classes and 3 compromise classes) defined in Table 2.

| Column | Description |
|:--|:--|
| `Class_ID`, `Class_name` | Class identifier (`VC-01` to `VC-11`, `CC-01` to `CC-03`) and class name. |
| `Threat_enabler` | `Exploit` for vulnerability classes and `Compromise` for compromise classes. |
| `Stage` | Applicable reference-model stages (`N/A` for compromise classes). |
| `Inclusion_criteria` | Conditions required for an attack or disclosure to belong to the class. |
| `Distinguishing_criteria` | Criteria separating the class from its nearest neighbor classes. |

## cwe_mapping.csv

Contains the CWE 4.20 mapping for all 11 vulnerability classes (Section V-C, Tables 6 and 11, Appendix C).

| Column | Description |
|:--|:--|
| `Class_ID` | Vulnerability class identifier. |
| `CWE_version` | CWE release version (`4.20`). |
| `Reviewer1_verdict`, `Reviewer2_verdict`, `Final_verdict` | `Clean` (single Base or Variant entry covers the complete mechanism), `Contested` (partial, competing, or Class/Pillar-level entries), `Uncodeable` (multiple distinct mechanisms), or `No counterpart` (no CWE entry exists). |
| `Reviewer1_entries`, `Reviewer2_entries`, `Final_entries` | Assigned CWE entry IDs. |
| `Reviewer1_other_candidate_entries`, `Reviewer2_other_candidate_entries` | Additional candidate CWE entries considered but not selected (`None` if none). |
| `Decision_rationale` | Rationale for the resolved verdict. |

## reviewer_agreement.csv

Contains 790 independently coded field-level records used to compute inter-rater agreement prior to disagreement resolution (Appendix B, Table 10).

| Column | Description |
|:--|:--|
| `Task` | Coding task: `Attack labels` (57 EBAs and 23 disclosures across the 6 fields of Table 10), `Scope and runtime` (57 EBAs), `Trusted asset` (28 candidate CBAs), `Defense labels` (random sample of 16 analysis techniques and 11 verification designs), `Upgrade authority`, or `Infrastructure reliance` (41 security-focused verification designs). |
| `Record_ID` | Attack, disclosure, or publication identifier. |
| `Field` | Coded field name matching the primary tables. |
| `Reviewer1_value`, `Reviewer2_value` | Independent pre-resolution labels of Reviewer 1 and Reviewer 2. |
| `Final_value` | Resolved final label recorded in the released datasets. |
| `Decision_rationale` | Resolution rationale for disagreements (`N/A` when reviewers agreed). |

## evidence.csv

Contains 563 supporting source records covering attacks, disclosures, excluded/watchlist candidates, defense publications, and catalog-comparison reports (Appendix E).

| Column | Description |
|:--|:--|
| `Evidence_ID` | Unique evidence identifier (`EVD-`). |
| `Record_type` | `EBA`, `CBA`, `Disclosure`, `Excluded candidate`, `Watchlist candidate`, `Publication`, or `Sensitivity-only report`. |
| `Record_ID` | Supported record, candidate, publication, or report identifier. |
| `Supported_field` | `Admission and classification`, `Defense labels`, or `Sensitivity analysis`. |
| `Publisher` | Source publisher name. |
| `Original_URL` | Original source URL. |
| `Archive_URL` | Wayback Machine snapshot URL, or `N/A (DOI)` for academic publications identified by DOI. |

## collection_flow.csv

Contains the 17 sequential collection and screening steps across both datasets. Every count is independently reproduced from the primary tables.

| Column | Description |
|:--|:--|
| `Dataset` | `Attacks and disclosures` or `Defense census`. |
| `Step`, `Method` | Pipeline stage name and procedure (including exact query strings). |
| `Input_count`, `Input_unit` | Input record count and unit (`N/A` for initial collection steps). |
| `Output_count`, `Output_unit` | Output record count and unit. |
| `Removed_count` | Number of records removed at that step. |
| `Period_start`, `Period_end` | Collection window covered by the step. |

## catalog_comparison.csv

Contains all 92 entries from the two published attack catalogs used for the post-hoc completeness check (Appendix A).

| Column | Description |
|:--|:--|
| `Catalog` | `Azad et al. (2025)` or `Wu et al. (2025)`. |
| `Catalog_row` | Row index in the source catalog. |
| `Name_in_catalog`, `Date_in_catalog`, `Loss_in_catalog_USD` | Entry metadata as reported in the source catalog. |
| `Register_record_ID` | Matching identifier in our registers, or `N/A` if absent. |
| `Reason_not_in_registers` | Reason an entry is absent (`Not in the corpus`, `Report excluded at the LLM screen`, or `Report excluded at the LLM screen; a compromise, counted in the sensitivity analysis` for the two CBAs in Appendix A). |

---

## Generated Result Files

The following files in `results/` are generated automatically by `scripts/reproduce.py` and should not be edited manually:

| File | Description |
|:--|:--|
| `results/paper_numbers.json` | All reproduced counts, shares, intervals, and statistical test results. |
| `results/technique_mapping.csv` | Pairwise mapping of EBAs and disclosures (`Record_ID`) against analysis techniques, reporting `Target_class`, `Target_runtime`, `Analysis_scope`, overall `Corresponds` (`Yes`/`No`), and `Publication_timing` (Section VI-A). |
| `results/design_trust_assumptions.csv` | Mapping of each security-focused verification design to the compromise classes that break its stated trust assumptions (Section VI-B). |
| `results/tab_compromise_designs_data.csv` | Aggregated counts for Table 8 (compromise classes, CBA counts, and verification design counts, including designs stating no trust in those assets). |
| `results/fig_timeline_data.csv`, `results/fig_miss_data.csv` | Aggregated datasets underlying Figures 1 and 5. |
