# Out-of-Tree Kernel Modules: DKMS and Alternatives

A technical guide to rebuilding and signing out-of-tree Linux kernel modules
automatically for every kernel, with and without UEFI Secure Boot.

An out-of-tree module must be rebuilt (or proven compatible) for each kernel,
then signed with a key that kernel trusts. The guide compares the mechanisms
that automate these two steps — DKMS, akmods/kmodtool, weak-modules (kABI),
module-assistant, SUSE Kernel Module Packages, native RPM/DEB packages — and
upstream integration, which removes the problem altogether. It covers:

- fundamentals: `vermagic`, `modversions`, kABI, module signature format;
- Secure Boot and lockdown: signed vs. unsigned kernels and modules;
- key management: key generation, MOK enrollment, `sign-file`, UEFI db, PKI;
- troubleshooting, choosing a mechanism, and the complete Linux boot chain.

## Documents

| File | Description |
| :--- | :--- |
| [docs/dkms-and-alternatives-kernel-module-signing-secure-boot.pdf](docs/dkms-and-alternatives-kernel-module-signing-secure-boot.pdf) | The guide, in English (generated) |
| [docs/dkms-and-alternatives-kernel-module-signing-secure-boot.md](docs/dkms-and-alternatives-kernel-module-signing-secure-boot.md) | Its Markdown source |
| [docs/diagrams/](docs/diagrams/) | Figures, as Graphviz `.dot` sources |
| [docs/style.css](docs/style.css) | Print stylesheet (A4, page numbers) |
| [docs/build-pdf.sh](docs/build-pdf.sh) | Markdown → PDF build script |
| [docs/fr/dkms-and-alternatives-kernel-module-signing-secure-boot.fr.pdf](docs/fr/dkms-and-alternatives-kernel-module-signing-secure-boot.fr.pdf) | Original French version |

## Building the PDF

```sh
docs/build-pdf.sh                       # -> docs/dkms-and-alternatives-kernel-module-signing-secure-boot.pdf
docs/build-pdf.sh SOURCE.md OUTPUT.pdf  # any other Markdown file
PDF_ENGINE=weasyprint docs/build-pdf.sh # force WeasyPrint instead of Chrome
```

The pipeline is:

1. `docs/diagrams/*.dot` → SVG with Graphviz `dot`;
2. Markdown + `style.css` → self-contained HTML with pandoc (table of contents,
   syntax highlighting, embedded figures);
3. HTML → PDF with headless Chrome/Chromium (≥ 131 for page numbers), or
   WeasyPrint as a fallback.

Intermediate files go to `docs/build/` (ignored by git).

### Requirements

| Tool | Debian/Ubuntu package |
| :--- | :--- |
| pandoc ≥ 2.9 | `pandoc` |
| Graphviz | `graphviz` |
| Chrome/Chromium, or WeasyPrint | `chromium` / `google-chrome-stable`, or `weasyprint` |
| DejaVu fonts | `fonts-dejavu` |
