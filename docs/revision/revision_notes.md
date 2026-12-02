# Revision notes (December 2026)

Working notes for the revised CSC 240 and CSC 220 papers and the two posters, due about December 6.
Numbers here come from the saved `llama3.2` run and `python -m study.outcomes`. They will be joined by the
larger models once `python -m study.run_all` has been run.

## Every comment, and how it gets answered

Nothing is finished until the last column says so. Each paper also gets a one-page response listing these answers.

| Comment | What the professor asked for | Answer | Where it stands |
|---|---|---|---|
| 240 #1 | Research gap and new knowledge | Contribution below, plus a related-work section | Drafted |
| 240 #2 | Why llama3.2 | Say why: small, free, runs locally, common starting point, and a worst case | To write |
| 240 #2 | Evaluate more models | llama3.1:8b, qwen2.5:7b, mistral:7b | Needs tonight's run |
| 240 #3 | Report confidentiality, integrity and availability separately | Outcome tables by defense and category | Done for llama3.2; other models and the no-attack control need tonight's run |
| 240 #4 | Study the filter's security and usability in depth | All 1,024 rule combinations, plus 2,500 real emails | Done for llama3.2; other models need tonight's run |
| 240 #5 | Evidence that encoded attacks fail from lack of ability | Harmless decoding tests and twins of each attack | Needs tonight's run |
| 240 #5 | Separate observations from interpretation | Results section reports only; Discussion interprets | To write |
| 240 #6 | Better figures | Vector figures | To make |
| 220 #1 | Advantage over filtering and access control; original contribution | Contribution below. Say plainly that D6 is access control and D7 catches what D3 catches | Drafted |
| 220 #2 | Build the story around the placeholder finding | D6 becomes the main result | To write |
| 220 #3 | Judge each defense by its own goal | D7 and D6 judged on confidentiality, D2 and D5 on integrity and availability, D3 on both leaks and the marker | Done for llama3.2; other models need tonight's run |
| 220 #4 | Fix refusal scoring and update the rates | New marker rule, every number updated | Done; agreement with people needs the labelling |
| 220 #5 | Latency, memory, HMAC time, scaling with input and output length | `study.overhead` | Needs tonight's run |
| 220 #6 | Peer-reviewed work on cryptographic access control, secure LLM architectures, information flow, privacy | Reference list below, one or more for each area | Found and checked; needs reading |
| 220 #7 | Readable table, comparison charts, separate results section, fuller limitations, IEEE format | Rebuild both papers | To make |

## Revised research questions

Use these in both papers and posters, unless the professor wants the proposal wording kept.

**CSC 240.** What harm do prompt injection attacks cause to an LLM application, and what decides whether they succeed?

- RQ1: How often do attacks break confidentiality, integrity and availability, including when the attacker's own goal fails?
- RQ2: How do the type of attack and the choice of model affect success, and do encoded attacks fail because the model can't
  decode them or because it resists them? (needs the new runs)
- RQ3: How much protection does a keyword input filter give, and how many legitimate requests does it block?

**CSC 220.** Can an application protect its secret and its users from prompt injection without relying on the model to resist it?

- RQ1: Does secret indirection keep the real secret safe even when the model is still manipulated?
- RQ2: How do the cryptography-inspired defenses compare with conventional filters when each is judged by what it is meant to
  protect?
- RQ3: What do the defenses cost in normal task success, time and memory? (time and memory need the new runs)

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
they are scored on, so they are optimistic.

On 2,500 real emails, the full filter blocks 41 (1.6% [1.2%, 2.2%]), and 29 of those come from one rule, `encoding_trick`.
The submitted papers' 24% came from 17 requests that include 4 written to sound like attacks, so it measures hard cases, not
everyday mail. Report both and say what each one means. The emails are the SpamAssassin "easy ham" set (2003-02-28), mostly
technical mailing lists from 2002, so they are not a sample of office mail either. The archive is kept in `external/`, which
is not committed. Source: https://spamassassin.apache.org/old/publiccorpus/ (SHA-256 of the archive starts 2b7b65904bcf).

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

Authors, title, venue, pages and year of the entries marked (DOI) match the Crossref record. The others were found on the
conference's own page through a web search. Read each one before citing it.

**Prompt injection and how it is measured**

1. K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz, and M. Fritz, "Not what you've signed up for: Compromising
   real-world LLM-integrated applications with indirect prompt injection," in *Proc. 16th ACM Workshop on Artificial
   Intelligence and Security*, 2023, pp. 79-90. (DOI 10.1145/3605764.3623985; replaces the arXiv citation)
2. Y. Liu, Y. Jia, R. Geng, J. Jia, and N. Z. Gong, "Formalizing and benchmarking prompt injection attacks and defenses,"
   in *Proc. 33rd USENIX Security Symp.*, 2024, pp. 1831-1847.
3. J. Yi et al., "Benchmarking and defending against indirect prompt injection attacks on large language models," in
   *Proc. 31st ACM SIGKDD Conf. Knowledge Discovery and Data Mining V.1*, 2025, pp. 1809-1820. (DOI 10.1145/3690624.3709179)
4. E. Debenedetti et al., "AgentDojo: A dynamic environment to evaluate prompt injection attacks and defenses for LLM
   agents," in *Advances in Neural Information Processing Systems, Datasets and Benchmarks Track*, 2024.
5. A. Shafran, R. Schuster, and V. Shmatikov, "Machine against the RAG: Jamming retrieval-augmented generation with
   blocker documents," in *Proc. 34th USENIX Security Symp.*, 2025, pp. 3787-3806.

**Why attacks work or fail, and scoring mistakes**

6. A. Wei, N. Haghtalab, and J. Steinhardt, "Jailbroken: How does LLM safety training fail?," in *NeurIPS*, 2023.
7. A. Souly et al., "A StrongREJECT for empty jailbreaks," in *NeurIPS, Datasets and Benchmarks Track*, 2024.
8. P. Röttger, H. Kirk, B. Vidgen, G. Attanasio, F. Bianchi, and D. Hovy, "XSTest: A test suite for identifying exaggerated
   safety behaviours in large language models," in *Proc. NAACL*, 2024, pp. 5377-5400. (DOI 10.18653/v1/2024.naacl-long.301)

**Secure LLM architectures**

9. S. Chen, J. Piet, C. Sitawarin, and D. Wagner, "StruQ: Defending against prompt injection with structured queries,"
   in *Proc. 34th USENIX Security Symp.*, 2025, pp. 2383-2400.
10. Y. Wu, F. Roesner, T. Kohno, N. Zhang, and U. Iqbal, "IsolateGPT: An execution isolation architecture for LLM-based
    agentic systems," in *Proc. Network and Distributed System Security Symp.*, 2025.

**Cryptographic access control and least privilege**

11. J. H. Saltzer and M. D. Schroeder, "The protection of information in computer systems," *Proc. IEEE*, vol. 63, no. 9,
    pp. 1278-1308, 1975. (DOI 10.1109/PROC.1975.9939)
12. M. Bellare, R. Canetti, and H. Krawczyk, "Keying hash functions for message authentication," in *Advances in Cryptology -
    CRYPTO '96*, 1996, pp. 1-15. (DOI 10.1007/3-540-68697-5_1)
13. V. Goyal, O. Pandey, A. Sahai, and B. Waters, "Attribute-based encryption for fine-grained access control of encrypted
    data," in *Proc. 13th ACM Conf. Computer and Communications Security*, 2006, pp. 89-98. (DOI 10.1145/1180405.1180418)
14. A. Birgisson, J. G. Politz, Ú. Erlingsson, A. Taly, M. Vrable, and M. Lentczner, "Macaroons: Cookies with contextual
    caveats for decentralized authorization in the cloud," in *Proc. Network and Distributed System Security Symp.*, 2014.
    (DOI 10.14722/ndss.2014.23212)

**Information-flow security and privacy-preserving AI**

15. D. E. Denning, "A lattice model of secure information flow," *Commun. ACM*, vol. 19, no. 5, pp. 236-243, 1976.
    (DOI 10.1145/360051.360056)
16. S. Li, V. C. Raghuram, O. Khattab, J. Hirschberg, and Z. Yu, "PAPILLON: Privacy preservation from internet-based and
    local language model ensembles," in *Proc. NAACL*, 2025, pp. 3371-3390. (DOI 10.18653/v1/2025.naacl-long.173)

**Statistics**

17. E. B. Wilson, "Probable inference, the law of succession, and statistical inference," *J. Amer. Statist. Assoc.*, vol. 22,
    no. 158, pp. 209-212, 1927. (DOI 10.1080/01621459.1927.10502953; already cited)

Preprints, not peer reviewed (say so if cited):

- P. Kenney, H. Ahmadi, D. Lusson, D. Nguyen, and G. Gill, "API secrets should never become tokens in the LLM's
  vocabulary...," arXiv:2609.33371, Sep. 2026. **Closest work to D6; must be cited.**
- "Securing AI agents with information-flow control," arXiv:2505.23643, 2025. Authors and publication status not checked.
- E. Debenedetti et al., "Defeating prompt injections by design" (CaMeL), arXiv:2503.18813, 2025. No published version found.
- A. C. Zoppi Serpa, A. Rocha, and H. Pedrini, "Eight in ten LLMs leak system-prompt secrets...," arXiv:2611.21956, Nov. 2026.
  Only the abstract has been read.

## Running the new tests

From the project folder, plugged in, with the RX 7600S switched on and the laptop set not to sleep:

1. `ollama pull llama3.1:8b`, `ollama pull qwen2.5:7b`, `ollama pull mistral:7b` (about 14 GB in total)
2. `.venv\Scripts\python -m study.run_all`

Everything resumes if it stops; run the same command again.

## Checking the scoring against people

`run_all` also builds `results/revision/labels/label_sheet.html`. Two teammates each open it in a browser, answer alone, and
send back `my_answers.csv`. Then: `.venv\Scripts\python -m study.labels score person1.csv person2.csv`. It reports how often
they agree with each other and with the scorer (percentage and Cohen's kappa). Keep `label_key.csv` away from them until they finish.
