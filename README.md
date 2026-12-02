# DecompWeb

Local-first browser & CLI static binary analyzer for **Windows PE (.exe/.dll)**, **Linux ELF (.elf/.so)**, **Mach-O**, and **WebAssembly (.wasm)**.

## Features
- **100% Client-Side Privacy:** Drop any binary into `index.html`—files are parsed strictly in local browser memory with zero uploads.
- **Shannon Entropy Heatmap:** 256-byte sliding-block entropy visualizer that highlights packed/encrypted sections (`> 7.2`).
- **PE & ELF Section Parser:** Extracts section offsets, raw sizes, and per-section packing alerts.
- **String & IOC Extractor:** Instant ASCII string search + automatic detection of URLs, IPv4 addresses, DLL imports, shell commands, and registry paths.
- **One-Click Exports:** Download Markdown reports, structured JSON, or ready-to-use **YARA rules**.
- **Zero-Dependency Python CLI (`app.py`):** Run batch static analysis from the terminal or Docker.

## Quick Start
- **Web App:** Open `index.html` in your browser (or visit the live GitHub Pages site).
- **CLI:** `python app.py path/to/binary.exe`
- **Self-Test:** `python app.py`
- **Docker:** `docker build -t decompweb . && docker run --rm decompweb`

## Support / Pro CLI License ($5 USDC)
- **EVM / USDC (Base, Ethereum, Arbitrum, Polygon):** `0x86a781d27cc143c9e00b9d1061715d04d04c49ff`
- **Solana (SOL / USDC):** `246DetXsjauxANi9g8Evq8sWUbm3gZk9xpsRyw4QHUEE`
