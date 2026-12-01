# Team Cache — How we collaborate

Work on the public GitHub repository: https://github.com/Tillbohr/intrusion-detector

1. Pull the latest main: `git checkout main` then `git pull origin main`.
2. Create your own feature branch: `git checkout -b feature/kaleb-rules` (replace name/task).
3. Edit only the files for your component when possible; coordinate changes to shared models.
4. Run `python -m unittest discover -s tests -v` before committing.
5. Commit: `git add .` then `git commit -m "Describe what changed"`.
6. Push: `git push -u origin feature/kaleb-rules`.
7. Open a pull request on GitHub so another teammate can review before merging into main.

Avoid committing `.venv/`, large derived output files, personal paths or credentials. The original project PCAPNG captures are already tracked in the repository. Do not duplicate them in each branch or add other large datasets without agreement.

`cache_ids/models.py` is shared by everyone, so agree as a team before changing it.

## Work

| Person | Files | Done | Still to do |
|---|---|---|---|
| Melvin | `cache_ids/packets.py`, `cache_ids/runner.py`, `cache_ids/__main__.py` | Parser, integration and command line (PR #1) | System design section of the paper; update `README.md` with final results |
| Kaleb | `cache_ids/rules.py`, `tests/test_rules.py` | Rate-rule false alarm and duplicate-alert fixes (PR #3) | Remove "(Kaleb)" from the "Threshold changes" heading in the `rules.py` docstring; detection rules section of the paper |
| Tyler | `evaluate.py`, `docs/TESTING_CHECKLIST.md`, `docs/TEST_RESULTS.md` | `evaluate.py` fixes (PR #2); official results in `docs/TEST_RESULTS.md` | Wireshark screenshots next to each alert; demo run, with a recorded backup; experiment setup and results sections of the paper |
| Michael | `docs/` | ppt | System diagram that matches the code; related work and references; IEEE paper template and final formatting; one-page ethics document |

Official results, including the Wireshark counts the parser is checked against, are in [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md).

## Presentation: Thursday, December 3, 2:10 PM

| Slides | Presenter | Topic |
|---|---|---|
| 1–4 | Michael | Title, problem and goals, related work, test environment |
| 5–8 | Melvin | System design: pipeline, PacketEvent, port scan walkthrough, design choices |
| 9–10 | Kaleb | Detection rules; tuning challenges and fixes |
| 11–13 | Tyler | Results and live demo |
| 14–17 | Michael | Limitations and future work, conclusion, references, questions |


## Final submission checklist

- [x] Source code, tests and the three captures in the repository
- [x] Official test results (`docs/TEST_RESULTS.md`)
- [ ] Wireshark screenshots and demo evidence
- [ ] System diagram
- [ ] IEEE final paper (PDF)
- [ ] One-page ethics document (separate from the paper)
- [ ] Final slides
- [ ] `README.md` updated with the final results
