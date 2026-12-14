# Python Rekor Monitor

A Python project developed for NYU CS-GY 9223: Software Supply Chain Security.

This project is based on starter code provided for Assignment 1. It implements functionality for interacting with Sigstore's Rekor transparency log, including retrieving log entries, verifying Merkle inclusion proofs, and working with checkpoint information.

## Requirements

- Python
- Poetry
- Git

## Installation

1. Clone the repository:

   ```bash
   git clone https://github.com/dh2591/sscs-assignment1-sigstore-and-intoto.git
   ```

2. Open the project directory:

   ```bash
   cd sscs-assignment1-sigstore-and-intoto
   ```

3. Install dependencies:

   ```bash
   poetry install
   ```

## Usage

The program is run through the `rekor_monitor` Python package.

To view the available command-line options:

```bash
poetry run python -m rekor_monitor.main --help
```

To request verification of a Rekor inclusion proof:

```bash
poetry run python -m rekor_monitor.main --inclusion 2959795689 --artifact artifact.md
```

Replace the example log index and artifact path with the values you want to verify.

Some operations require an internet connection to access Rekor.

## Development

This project uses Poetry for dependency management.

Run Ruff to check coding style:

```bash
poetry run ruff check rekor_monitor/ tests/
```

Run mypy for type checking:

```bash
poetry run mypy rekor_monitor/ tests/
```

Run Bandit for security analysis:

```bash
poetry run bandit -r rekor_monitor/
```

## Testing

Automated tests are located in the `tests/` directory.

Run tests using:

```bash
poetry run python -m pytest tests/ -v
```

## Contributing

See `CONTRIBUTING.md` for contribution guidelines.

## Security

See `SECURITY.md` for instructions on reporting vulnerabilities.

## License

See the `LICENSE` file for the project's stated license. 

## Acknowledgments

The original project template was provided for NYU CS-GY 9223: Software Supply Chain Security. The missing functionality and subsequent improvements were completed as part of the course assignments.

[![Build Status](https://github.com/dh2591/sscs-assignment1-sigstore-and-intoto/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/dh2591/sscs-assignment1-sigstore-and-intoto/actions/workflows/ci.yml)

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/dh2591/sscs-assignment1-sigstore-and-intoto/badge)](https://scorecard.dev/viewer/?uri=github.com/dh2591/sscs-assignment1-sigstore-and-intoto)

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18164/badge)](https://www.bestpractices.dev/projects/18164)