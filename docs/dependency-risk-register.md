# Temporary dependency risk acceptance: Pillow CVE-2026-137940

- **Advisory:** [CVE-2026-137940 / GHSA-rr9w-vmjp-9cg9](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9)
- **Affected dependency:** Pillow, currently transitive through ReportLab
- **Locked version at acceptance:** 13.0.0
- **Severity:** Moderate (CVSS 4.0: 5.7)
- **Status:** Temporary, narrowly scoped audit exception
- **Accepted:** 2026-12-30
- **Review by:** 2027-01-13

## Finding and exposure

The flaw is in Pillow's `ImageMath` integer divide/modulo operators when the
minimum signed 32-bit integer is divided or reduced by -1. A specially crafted
TIFF can provide the relevant image value, and the affected operation can crash
the process.

Pillow is not a direct application dependency; it is present transitively via
ReportLab. The application does not call Pillow's `ImageMath` API and does not
ingest or process user-supplied image files. This substantially reduces the
documented attack path, but does not make the vulnerable library harmless or
eliminate all possible exposure.

As of 2026-12-30, the upstream GitHub advisory identifies versions through
13.0.0 as affected and the available PyPI advisory data does not identify a
published fixed PyPI release. Do not infer that a development build or an
operating-system vendor backport is an acceptable PyPI lockfile replacement.

## Compensating controls

1. Keep the exception limited to this one CVE; do not add package-wide or
   severity-wide audit ignores.
2. Keep Pillow hash-pinned in `requirements.txt`.
3. Run `scripts/check_pillow_cve_waiver.py requirements.txt` before both
   dependency-audit steps. The guard fails if Pillow disappears from the lock
   or moves beyond 13.0.0, forcing removal/review of the exception.
4. Continue scheduled dependency audits and review upstream advisory/release
   status by the review date.
5. Do not enable image ingestion or call Pillow ImageMath while this waiver is
   active.

## Exit criteria

Remove `--ignore-vuln CVE-2026-137940` from every workflow as soon as a fixed
stable PyPI release is available and the lock can be upgraded to it. Regenerate
the hash lock, run the full test suite and unignored `pip-audit`, then delete
this risk acceptance and its guard script. If no fixed release is available by
2027-01-13, reassess whether to keep the exception, replace/avoid the
transitive dependency, or introduce stronger isolation.
