# Screening and Targeted-Search Methodology

This document details two components of the data collection procedure that are not captured directly in the CSV tables: the verbatim prompt used for LLM-based feed screening, and the sources and queries used for the targeted search (Section IV-A, Appendix A).

## LLM-Based Feed Screening

The 1,303 reports collected from public feeds and web search were divided into 14 batches: batches 1 through 12 contained 95 reports each, batch 13 contained 90 reports, and batch 14 contained 73 reports. Each batch was evaluated independently by three large language models (LLMs): GPT-5.3 (Thinking), Claude Opus 4.6 (Extended thinking), and Gemini 3.1 Pro (Extended reasoning). Each model evaluated every report independently without access to the outputs of the other models.

Each input batch was formatted as a CSV table with the following schema:

```csv
Candidate_ID,Target_Name,Reported_Date,Reported_Loss_USD,Attack_Method_Snippet,Description_Snippet
```

`Candidate_ID` corresponds to `Report_ID` (`RAW-`) in `data/llm_screening.csv`.

A report was excluded only when all three LLMs independently classified it as `OUT_OF_SCOPE`. Any record rated `IN_SCOPE` or `BORDERLINE` by at least one LLM was retained for manual review. This step assessed topical relevance only. All subsequent admission, classification, and mapping decisions were made manually by the authors against primary sources.

The verbatim prompt supplied with every batch is reproduced below:

```text
You are an expert Web3 security researcher and academic auditor conducting an empirical systematization of knowledge (SoK) on Cross-Chain Bridge Security.

Below is a batch of raw candidate incident records harvested from Web3 vulnerability trackers. Many of these entries are general DeFi exploits, phishing scams, or single-chain bugs that do not involve cross-chain bridge mechanisms.

Your task is to classify each record's relevance to Cross-Chain Bridges using our standardized triage codebook.

### DEFINITIONS:
1. IN_SCOPE:
   - The incident directly involves a cross-chain bridge protocol, cross-chain messaging network, relayer network, inter-blockchain communication (IBC) protocol, light client verifier, multi-chain liquidity pool, or wrapped token mint/burn bridge endpoint.
   - Includes exploits, protocol vulnerabilities, white-hat disclosures, or key/validator compromises specifically controlling bridge machinery.

2. BORDERLINE:
   - The incident involves cross-chain components, cross-chain DEX aggregators, liquidity networks, or ambiguous reports where cross-chain messaging failure may have occurred.
   - Any record where primary-source post-mortem review is required to definitively determine whether the bridge infrastructure was exploited.

3. OUT_OF_SCOPE:
   - Single-chain smart contract exploits (e.g., standard Uniswap/SushiSwap pool drains, reentrancy on isolated lending markets like Euler or Aave, flash-loan price manipulation on a single DEX).
   - Phishing, front-end DNS hijacking, social engineering of user wallets, or Discord/Telegram scams.
   - Centralized exchange (CEX) internal ledger thefts or wallet compromises unrelated to cross-chain bridge validation.

### CRITICAL INSTRUCTION ON RECALL:
We operate under an extreme recall imperative: IT IS ACCEPTABLE TO CLASSIFY AS BORDERLINE IF YOU ARE UNCERTAIN. DO NOT ELIMINATE A RECORD UNLESS YOU ARE CONFIDENT IT HAS ZERO RELEVANCE TO CROSS-CHAIN BRIDGING.

### OUTPUT FORMAT:
You must output ONLY a valid CSV block with three columns (include header):
Candidate_ID,Verdict,Justification_Snippet

- Candidate_ID: Exactly match the input ID (e.g., RAW-0001)
- Verdict: Must be exactly one of: IN_SCOPE, BORDERLINE, OUT_OF_SCOPE
- Justification_Snippet: Technical justification citing target mechanism and failure locus.
```

`data/llm_screening.csv` records the verdict returned by each LLM for all 1,303 reports. Generated justification snippets are excluded.

## Targeted Search

Public incident feeds primarily track loss-bearing attacks and therefore omit pre-exploitation disclosures, attacks reported exclusively in security advisories or technical blogs, and events indexed under non-bridge labels. To recover such events, we conducted a targeted search across four channels:

| Channel | Sources | Scope and Queries |
|:--|:--|:--|
| 1. Bug bounties | Immunefi bug-fix reviews; HackerOne Web3 disclosures | Bridge, cross-chain, messaging, relayer, and light-client categories |
| 2. Security advisories | GitHub Advisory Database; repositories `cosmos/ibc-go`, `wormhole-foundation/wormhole`, `layerzero-labs/LayerZero-v2`, `threshold-network/tbtc`, and the Solana Program Library | Terms including proof malleability, nullifier reuse, packet timeout, forged receipt, event spoofing, and signature verification |
| 3. Security firms | Published analyses and audit reports from Trail of Bits, OpenZeppelin, ConsenSys Diligence, Zellic, OtterSec, and Veridise | Cross-chain bridge analyses and vulnerability disclosures |
| 4. Targeted queries | Web search, per-bridge searches, and reference lists of prior bridge studies | `("bridge" OR "cross-chain" OR "relayer") AND ("exploit" OR "vulnerability" OR "bug bounty" OR "post-mortem")`; `("light client" OR "SPV proof" OR "state commitment") AND ("bypass" OR "malleability" OR "forgery")`; `site:immunefi.com/blog "bridge"`; `site:github.com/advisories "cross-chain"` |

Additional manual searches and exploratory queries were conducted to identify missing events. Every candidate identified through any channel was verified against primary sources before entering the candidate pool.

The targeted search yielded 69 candidate events (`data/candidates.csv`, `Collection_route` = `Targeted search`). All 69 candidates underwent the same three admission tests as candidates from the public feeds, independently of their discovery channel. Of these 69 candidates, 24 attacks and 23 disclosures were admitted, 13 were excluded, and 9 were placed on the watchlist. All 23 disclosures originated from the targeted search.
