# Contributing

Thanks for helping. Small, focused pull requests are easiest to review.

## Set up

```bash
python3 -m venv .venv && . .venv/bin/activate
python -m pip install -e ".[dev,mcp,langchain,openai-agents]"
python -m spacy download en_core_web_sm
python -m spacy download xx_ent_wiki_sm
```

## Before you open a pull request

```bash
python -m pytest -q                                    # Python tests
python -m ruff check .                                 # lint
cd collector/processor/taintpolicy && go test ./...   # Go policy processor
```

All three must pass. CI runs the same commands.

`tests/test_fuzz_restore.py` runs a small number of generated cases by
default. For a longer run: `TAINTWARD_FUZZ_EXAMPLES=3000 python -m pytest tests/test_fuzz_restore.py`.

## Guidelines

- Use fake data only, in tests, examples and issues. Never paste real
  personal data or real keys.
- A change to detection should come with a benchmark run
  (`python bench/run_detection.py`) and the numbers in the pull request.
- A change to redaction or the vault needs a test that checks the raw value
  does not appear in the output.
- Keep docs in plain, simple English.

## Security updates

The security workflow (`.github/workflows/security.yml`) looks for known
problems in everything Taintward ships, every Monday. When it fails, it names
the package and the version that fixes it:

- **Go itself:** set the `toolchain` line in
  `collector/processor/taintpolicy/go.mod` to the newest patch version, and
  the digest of the `golang` image in `collector/Dockerfile`.
- **A Go package:** run `go get <package>@<version>` and `go mod tidy` in
  `collector/processor/taintpolicy`.
- **A part of the collector:** change its version in `collector/builder.yaml`,
  and the builder's version there, in `collector/Dockerfile` and in the
  workflow.
- **A Python package:** change its pin in `constraints.txt` and
  `constraints-adapters.txt`, then run `sh deploy/requirements/update.sh`.
- **An npm package:** run `npm audit fix` in `packages/taintward-js`.

Then run the tests again and [release](https://dcchoudhury15.github.io/Taintward/releasing/)
a patch version.

## Security issues

Please do not open a public issue. See [SECURITY.md](https://github.com/DCchoudhury15/Taintward/blob/main/SECURITY.md).
