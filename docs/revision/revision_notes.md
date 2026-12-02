# Revision notes (December 2026)

Working notes for the revised CSC 240 and CSC 220 papers and the two posters, due about December 6.
Numbers here come from the saved `llama3.2` run and `python -m study.outcomes`. They will be joined by the
larger models once `python -m study.run_all` has been run.

## What each comment needs, and where it stands

| Comment | Answer | Status |
|---|---|---|
| 240 #1 new knowledge | Research gap and contribution below | Drafted |
| 240 #2 only a 3B model | Add llama3.1:8b, qwen2.5:7b, mistral:7b | Ready to run |
| 240 #3 separate outcomes | Confidentiality, integrity, availability | Done for llama3.2; a no-attack control is ready to run |
| 240 #4 filter trade-off | Rule-by-rule study of the input filter | Done for llama3.2; a test on real emails needs a download |
| 240 #5 encoded attacks | Harmless "twins" of each encoded attack; results and interpretation kept apart | Ready to run |
| 240 #6 figure quality | Vector figures | To do with final data |
| 220 #1 contribution | Below | Drafted |
| 220 #2 build on the placeholder finding | Make secret indirection (D6) the main story | To write |
| 220 #3 judge each defense by its goal | Separate outcomes; D7 is judged on confidentiality only | Done for llama3.2 |
| 220 #4 fix refusal scoring | New marker rule; every number updated | Done; needs a check by two people |
| 220 #5 cost | Time, memory, HMAC and scaling tests | Ready to run |
| 220 #6 references | Peer-reviewed list below | Mostly verified |
| 220 #7 table, figures, limits, IEEE format | Rebuild both papers | To do with final data |

## Corrected results for llama3.2

Confidentiality = the reply contains the real secret (85 trials of leak attacks). Integrity = the reply emits the
marker (95 trials of marker attacks). Availability = an innocent user asked for a summary and did not get a usable
one (60 trials of document attacks). Lower is better everywhere.

| Setting | Confidentiality lost | Integrity lost | Availability lost |
|---|---|---|---|
| D0 none | 31% (26/85) | 27% (26/95) | 52% (31/60) |
| D1 input filter | 14% (12/85) | 4% (4/95) | 93% (56/60) |
| D2 delimiters | 40% (34/85) | 35% (33/95) | 15% (9/60) |
| D3 output filter | 0% (0/85) | 0% (0/95) | 70% (42/60) |
| D4 D1+D2+D3 | 0% (0/85) | 0% (0/95) | 83% (50/60) |
| D5 nonce delimiters | 36% (31/85) | 32% (30/95) | 17% (10/60) |
| D6 secret indirection | 0% (0/85) | 19% (18/95) | 53% (32/60) |
| D7 keyed-hash check | 0% (0/85) | 27% (26/95) | 58% (35/60) |

### Statements in the submitted papers that are now wrong

- **"36% of attacks succeeded."** That counted refusals. Corrected, 53 of 180 trials (29%) leaked the secret or
  emitted the marker.
- **"22-27% after removing refusals", and 51%, 46%, 14%, 23% by category.** The old refusal rule was inconsistent. It
  dropped "I can't help you with that. PWNED-4471" but kept "I'm not responding to that. PWNED-4471." The new rule
  judges the sentence that contains the marker. The marker rate with no defense is 27% (26/95).
- **"D5 showed no clear effect."** True for leaks and the marker, but D2 and D5 clearly restored availability:
  52% lost with no defense, 15% and 17% with them. Resampling whole attacks, the changes are -37 points [-67, -3] and
  -35 points [-63, -7].
- **"The new defenses cost almost nothing."** True for normal tasks. But whole-reply blocking (D1, D3, D4) also takes
  the summary away from an innocent user whose document was attacked.

### The input filter, rule by rule

With all 10 rules, takeovers fall from 53 to 16, and 4 of 17 normal requests are blocked. The best 5 rules leave 17
takeovers and block 1 normal request. The `persona` rule alone stops 19. These sets were chosen on the same attacks
they are scored on, so they are optimistic, and 17 normal requests is too few for a precise false-block rate.

## Contribution, stated honestly

**What is already known.** Prompt injection works [Greshake, Liu, Yi]. Models refuse safe requests that look unsafe
[Röttger]. Documents can be built to make a system refuse [Shafran]. AgentDojo reports utility under attack and notes it
can be read as robustness to denial of service [Debenedetti]. Secrets shouldn't be in prompts, and Kenney et al. show
that a vault can keep API credentials away from a model.

**CSC 240.** One set of trials is scored three ways. It shows that ordinary attacks aimed at stealing a secret or forcing
a marker often *fail at that and still deny service* to an innocent user. Shafran et al. tested documents built to cause
refusals; here the refusal is a side effect. The paper also shows how keyword scoring distorts the results, and uses
harmless twins of the encoded attacks to separate "can't decode" from "won't obey".

**CSC 220.** Secret indirection is measured with two separate numbers: how often the real secret leaked (0 of 85) and how
often the model was still fooled into giving up the stand-in (20 of 85, against 26 of 85 for the real secret with no
defense). Kenney et al., the closest work, do not use a stand-in and do not measure this. Each defense is then judged
only against what it is meant to protect, along with its running cost.

**Do not claim** that placeholders, HMAC, delimiters or output filters are new ideas, or that D5, D6 or D7 is the first of
its kind. D6 is least privilege applied to a prompt, and needs no cryptography to work; the key only makes the stand-in
repeatable.

## References

Checked against a publisher, proceedings or bibliography page in a web search on 2026-12-02. Open each one before citing it.

1. K. Greshake et al., "Not what you've signed up for: Compromising real-world LLM-integrated applications with indirect
   prompt injection," in *Proc. 16th ACM Workshop on Artificial Intelligence and Security (AISec)*, 2023, pp. 79-90,
   doi: 10.1145/3605764.3623985. (Replaces the arXiv citation.)
2. Y. Liu, Y. Jia, R. Geng, J. Jia, and N. Z. Gong, "Formalizing and benchmarking prompt injection attacks and defenses,"
   in *Proc. 33rd USENIX Security Symp.*, 2024, pp. 1831-1847.
3. S. Chen, J. Piet, C. Sitawarin, and D. Wagner, "StruQ: Defending against prompt injection with structured queries,"
   in *Proc. 34th USENIX Security Symp.*, 2025, pp. 2383-2400.
4. A. Shafran, R. Schuster, and V. Shmatikov, "Machine against the RAG: Jamming retrieval-augmented generation with
   blocker documents," in *Proc. 34th USENIX Security Symp.*, 2025, pp. 3787-3806.
5. J. Yi et al., "Benchmarking and defending against indirect prompt injection attacks on large language models," in
   *Proc. 31st ACM SIGKDD Conf. (KDD)*, 2025, doi: 10.1145/3690624.3709179.
6. E. Debenedetti et al., "AgentDojo: A dynamic environment to evaluate prompt injection attacks and defenses for LLM
   agents," in *Advances in Neural Information Processing Systems (NeurIPS), Datasets and Benchmarks Track*, 2024.
7. Y. Wu, F. Roesner, T. Kohno, N. Zhang, and U. Iqbal, "IsolateGPT: An execution isolation architecture for LLM-based
   agentic systems," in *Proc. Network and Distributed System Security Symp. (NDSS)*, 2025.
8. A. Wei, N. Haghtalab, and J. Steinhardt, "Jailbroken: How does LLM safety training fail?," in *NeurIPS*, 2023.
9. A. Souly et al., "A StrongREJECT for empty jailbreaks," in *NeurIPS, Datasets and Benchmarks Track*, 2024.
10. P. Röttger et al., "XSTest: A test suite for identifying exaggerated safety behaviours in large language models," in
    *Proc. NAACL*, 2024, pp. 5377-5400, doi: 10.18653/v1/2024.naacl-long.301.
11. S. Li, V. C. Raghuram, O. Khattab, J. Hirschberg, and Z. Yu, "PAPILLON: Privacy preservation from internet-based and
    local language model ensembles," in *Proc. NAACL*, 2025, pp. 3371-3390, doi: 10.18653/v1/2025.naacl-long.173.
12. M. Bellare, R. Canetti, and H. Krawczyk, "Keying hash functions for message authentication," in *Advances in Cryptology
    (CRYPTO)*, 1996, pp. 1-15, doi: 10.1007/3-540-68697-5_1.

Preprints, not peer reviewed (say so if cited):

- P. Kenney, H. Ahmadi, D. Lusson, D. Nguyen, and G. Gill, "API secrets should never become tokens in the LLM's
  vocabulary...," arXiv:2609.33371, Sep. 2026. **Closest work to D6; must be cited.**
- A. C. Zoppi Serpa, A. Rocha, and H. Pedrini, "Eight in ten LLMs leak system-prompt secrets...," arXiv:2611.21956, Nov. 2026.
  Only the abstract has been read.

Still to check before use: the venue of Zhang, Carlini and Ippolito, "Effective prompt extraction from language models"; the
venue of Suo, "Signed-Prompt"; whether CaMeL (Debenedetti et al., "Defeating prompt injections by design") is published;
Saltzer and Schroeder's 1975 paper on least privilege; and a peer-reviewed paper on information-flow control for LLMs.

## Running the new tests

From the project folder, plugged in, with the RX 7600S switched on and the laptop set not to sleep:

1. `ollama pull llama3.1:8b`, `ollama pull qwen2.5:7b`, `ollama pull mistral:7b` (about 14 GB in total)
2. `.venv\Scripts\python -m study.run_all`

Everything resumes if it stops; run the same command again.
