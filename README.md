# Setting Up a Python Virtual Environment for Pwntools

Follow these steps to create and configure a Python virtual environment for using [Pwntools](https://docs.pwntools.com/en/stable/) and [Unicorn](https://www.unicorn-engine.org/).

---

## 1. Create a Virtual Environment

```bash
python3 -m venv ~/pwntools-venv
```

## 2. Activate the Virtual Environment

```bash
source ~/pwntools-venv/bin/activate
```

## 3. Upgrade pip and Essential Packages

```bash
python3 -m pip install --upgrade pip setuptools wheel
```

## 4. Install Dependencies

```bash
ARCHFLAGS="-arch arm64" python3 -m pip install unicorn
python3 -m pip install pwntools
```

---

> **Note:**  
> When using a virtual environment, avoid hardcoding the Python interpreter path at the top of your scripts (e.g., `#!/usr/bin/env python3`).  
> Instead, activate the virtual environment before running your scripts to ensure the correct interpreter and dependencies are used.
# comp6447
