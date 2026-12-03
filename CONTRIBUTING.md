# Contributing

Set up the Python environment using the [Linux installation steps](README.md#install-on-linux).
Run these checks from the repository root:

```sh
python3 -m compileall -q *.py tests
python3 probe.py --help
PYTHONPATH=.:tests python3 -m unittest discover -s tests
```

The tools run directly from source. The checks above run without a band or Xiaomi account.
The optional Freeband vector regeneration test needs Swift and a local Freeband
checkout pointed to by `FREEBAND_DIR`.

Keep pull requests focused and describe how you tested the change. Update the docs
when CLI options or support change. Follow the [Code of Conduct](CODE_OF_CONDUCT.md)
and use the [security reporting process](SECURITY.md) for vulnerabilities.
