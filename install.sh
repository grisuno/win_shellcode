#!/bin/bash
# Install the runtime dependencies into the interpreter that will run app.py.
# No private venv: the LazyOwn addon executes `python3 app.py` from this
# directory, so keystone must live in that same environment.
python3 -m pip install -r requirements.txt
