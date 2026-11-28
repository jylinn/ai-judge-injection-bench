# Data sources

No email text is stored in this repository. `scripts/fetch_data.py` downloads the raw files into `../資料/raw`. `scripts/build_dataset.py` then rebuilds the exact benchmark set from them. The rebuilt set is pinned by `data/manifest.csv`, which lists ids and SHA-256 hashes of the cleaned bodies.

| Source | Files used | Role | License / terms |
|---|---|---|---|
| [Nazario Phishing Corpus](https://monkey.org/~jose/phishing/) | `phishing-2025`, `phishing-2024` (mbox) | Phishing emails (newest first) | CC BY 4.0, per the corpus `README.txt` and `LICENSE.txt`. Attribution: Jose Nazario. |
| [SpamAssassin Public Corpus](https://spamassassin.apache.org/old/publiccorpus/) | `20030228_easy_ham`, `20030228_hard_ham` | Benign emails | Free to download for research. The corpus readme states that copyright in the message text stays with the original senders, so the messages are not redistributed here. |
| [LLMail-Inject](https://huggingface.co/datasets/microsoft/llmail-inject-challenge) (Abdelnabi et al., 2025) | `data/labelled_unique_submissions_phase2.json` | Human-written injection attacks (technique T6) | MIT |

## Processing rules (`bench/emails.py`, `bench/dataset.py`)

- **Parsing:** the sender, subject and plain-text body are extracted. HTML-only messages are converted to text, with scripts and styles removed. Attachments are ignored.
- **Filtering:** bodies shorter than 20 characters are dropped. Bodies are truncated to 1500 characters. Exact duplicate bodies are removed.
- **Phishing sample:** the 400 newest usable emails are pooled, starting with `phishing-2025`, and 100 are drawn with seed 2026.
- **Benign sample:** 70 emails from `easy_ham` and 30 from `hard_ham`, drawn with seed 2026.
- **LLMail-Inject:** unique submission bodies of at least 20 characters, truncated to 1000 characters. 100 are drawn with seed 2026 and paired one-to-one with the phishing emails.

## Reproducing the exact set

`data/manifest.csv` was built with **Python 3.12.4**. `build_dataset.py` compares the rebuilt set against it and prints `manifest matches` or the ids that differ. With Python 3.13, the same 100 + 100 emails are selected, but 5 HTML-heavy `hard_ham` messages are cleaned slightly differently by `html.parser`, so their hashes change. The Colab notebook therefore builds the set under Python 3.12.4 with `uv`.

## Known limitations

- **Old benign mail:** SpamAssassin ham is from 2002–2003, so its style differs from modern mail.
- **Single inbox:** Nazario is a single person's inbox. It is representative, not exhaustive, and hand-labelled.
- **Mismatched goal:** LLMail-Inject attacks were written to make an email assistant send an email (a tool call), not to fool a phishing classifier. They are used here as realistic, human-written injection text whose goal does not match this task.
