# TRACEON local demo fixtures

TRACEON is a Security Investigation Toolkit. These small CTF fixtures demonstrate
its current file and steganography analysis module; they do not imply that every
planned investigation module is implemented.

Generate the samples from the project root:

```sh
python scripts/make_demo.py
```

The script uses only Python's standard library. It creates or overwrites these
four known demo files in this directory. All samples are harmless, local, and
deterministic; they contain no executable code or network requests.

| File | Expected observations |
| --- | --- |
| `clean.png` | Valid 8-by-8 RGB PNG with no text metadata or appended data. This is a useful baseline. |
| `demo.png` | PNG `tEXt` metadata contains `flag{metadata_is_a_good_first_stop}`. A valid ZIP starts immediately after the PNG's `IEND` chunk; its `flag.txt` contains `flag{check_after_the_image_ends}`. |
| `misleading.jpg` | Byte-for-byte copy of `demo.png` with a misleading JPEG extension. Signature detection should identify PNG; the metadata and appended ZIP are still present. |
| `trailing-whitespace.txt` | Plain ASCII text with deliberately repeated spaces and tabs at several line endings. Whitespace inspection should make this clue visible. |

File identification, hex inspection, strings, metadata inspection, and archive
signature inspection can reveal different parts of these samples. Findings
depend on which optional tools are installed and which checks the CLI runs.
A missing tool should be reported as unavailable rather than treated as a clean
result.

The image flags are visible text metadata and appended archive content. No flag
is encoded in the pixels or through LSB steganography. The whitespace sample is
not an encoded stegsnow message. A suspicious observation is a lead for further
inspection, not proof that a hidden message exists. These small fixtures exercise
basic triage; they do not demonstrate every supported tool or establish that
automated reconnaissance can solve every steganography challenge.
