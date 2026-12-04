#!/bin/sh
# build-pdf.sh -- convert the Markdown technical document to PDF.
#
# Pipeline:
#   1. diagrams/*.dot  --(Graphviz dot)-->  <build>/diagrams/*.svg
#   2. *.md + style.css --(pandoc)-->       <build>/<name>.html  (self-contained)
#   3. HTML --(headless Chrome/Chromium, or WeasyPrint as a fallback)--> <name>.pdf
#
# Usage:
#   docs/build-pdf.sh [SOURCE.md] [OUTPUT.pdf]
#
# Defaults: SOURCE = docs/dkms-and-alternatives-kernel-module-signing-secure-boot.md,
#           OUTPUT = same name with a .pdf extension, next to the source.
#
# Environment:
#   PDF_ENGINE=chrome|weasyprint   force a PDF engine (default: auto-detect)
#   CHROME=/path/to/chrome         Chrome/Chromium binary to use
#   BUILD_DIR=/path                intermediate files (default: docs/build)
#
# Requirements: pandoc (>= 2.19), graphviz (dot), and either
# google-chrome / chromium (>= 131 for page numbers) or weasyprint.
# Fonts: DejaVu Sans / DejaVu Sans Mono (fonts-dejavu).

set -eu

here=$(cd "$(dirname "$0")" && pwd)
src=${1:-$here/dkms-and-alternatives-kernel-module-signing-secure-boot.md}
src=$(cd "$(dirname "$src")" && pwd)/$(basename "$src")
name=$(basename "$src" .md)
out=${2:-$(dirname "$src")/$name.pdf}
build=${BUILD_DIR:-$here/build}

die() { echo "build-pdf.sh: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "'$1' not found ($2)"; }

need pandoc "install pandoc"
need dot "install graphviz"
[ -f "$src" ] || die "source not found: $src"

mkdir -p "$build/diagrams"

# 1. Diagrams
for dotfile in "$here"/diagrams/*.dot; do
  [ -e "$dotfile" ] || continue
  svg="$build/diagrams/$(basename "$dotfile" .dot).svg"
  echo "  DOT   $(basename "$dotfile")"
  dot -Tsvg "$dotfile" -o "$svg"
done

# 2. Markdown -> self-contained HTML
html="$build/$name.html"
echo "  HTML  $(basename "$html")"
# --syntax-highlighting is pandoc >= 3.8; older versions use --highlight-style.
if pandoc --help | grep -q -- '--syntax-highlighting'; then
  hl="--syntax-highlighting=pygments"
else
  hl="--highlight-style=pygments"
fi
# --embed-resources is pandoc >= 2.19; older versions use --self-contained.
if pandoc --help | grep -q -- '--embed-resources'; then
  embed="--embed-resources"
else
  embed="--self-contained"
fi
pandoc "$src" \
  --from markdown+pipe_tables+task_lists+implicit_figures \
  --to html5 \
  --standalone \
  "$embed" \
  --resource-path="$build:$here" \
  --css "$here/style.css" \
  --toc --toc-depth=2 \
  "$hl" \
  -o "$html"

# 3. HTML -> PDF
find_chrome() {
  if [ -n "${CHROME:-}" ]; then echo "$CHROME"; return; fi
  for c in google-chrome google-chrome-stable chromium chromium-browser; do
    if command -v "$c" >/dev/null 2>&1; then command -v "$c"; return; fi
  done
}

engine=${PDF_ENGINE:-}
chrome=$(find_chrome || true)
if [ -z "$engine" ]; then
  if [ -n "$chrome" ]; then engine=chrome
  elif command -v weasyprint >/dev/null 2>&1; then engine=weasyprint
  else die "no PDF engine: install google-chrome/chromium or weasyprint"
  fi
fi

tmp_pdf="$out.tmp.$$"
trap 'rm -f "$tmp_pdf"' EXIT INT TERM
echo "  PDF   $(basename "$out") ($engine)"
case $engine in
  chrome)
    [ -n "$chrome" ] || die "Chrome/Chromium not found (set CHROME=...)"
    profile=$(mktemp -d)
    "$chrome" --headless=new --disable-gpu --no-sandbox \
      --user-data-dir="$profile" \
      --no-pdf-header-footer \
      --print-to-pdf="$tmp_pdf" \
      "file://$html" >/dev/null 2>&1 || { rm -rf "$profile"; die "Chrome failed"; }
    rm -rf "$profile"
    ;;
  weasyprint)
    weasyprint "$html" "$tmp_pdf"
    ;;
  *) die "unknown PDF_ENGINE: $engine" ;;
esac

[ -s "$tmp_pdf" ] || die "empty PDF produced"
head -c 5 "$tmp_pdf" | grep -q '%PDF-' || die "output is not a PDF"
mv -f "$tmp_pdf" "$out"
trap - EXIT INT TERM
echo "  done: $out"
