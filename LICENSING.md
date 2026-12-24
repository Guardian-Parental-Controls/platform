# Guardian licensing

Guardian is **source-available**, not OSI-approved open source. The binding
licence for this repository is the [Noncommercial Source License 1.0
(NCSL-1.0)](LICENSE.md). This page is a plain-language summary; if it conflicts
with `LICENSE.md`, the licence text controls.

## At a glance

| Use | What the licence says |
|-----|------------------------|
| Personal and community use, education, open research, or evaluation | Allowed under NCSL-1.0 for Permitted Use, without a fee or commercial licence |
| Any commercial use | Requires a commercial licence granted by the Licensor before use |
| Organisational or operational use | Requires a commercial licence before use, including for nonprofits, schools, and government bodies |
| Private modifications for a Permitted Use | Allowed; private modifications may stay private |
| Sharing unmodified copies | Allowed under NCSL-1.0 with the licence and notices included; any use outside Permitted Use still needs a commercial licence |
| Sharing modifications | Allowed under NCSL-1.0 for a Permitted Use, with changes identified and the modification licensed to recipients on the same terms |
| Closed-source derivatives | Not permitted under NCSL-1.0; can be covered by a separate commercial licence |
| Guardian name and logos | No trademark or logo rights are granted; forks must use a distinct name and must not imply endorsement or confusion |

## Free uses (Permitted Use)

NCSL-1.0 grants rights for four categories of **Permitted Use**:

- **Personal and Community Use** — personal hobby, study, or experimentation,
  or volunteer noncommercial community projects, conducted independently of any
  Organisation. Voluntary tips, donations, or sponsorships that are not tied to
  delivering a product, feature, priority access, or service are fine.
- **Educational Use** — noncommercial teaching, learning, coursework, or thesis
  work, including standard tuition-funded courses. Work by a student on an
  employer's equipment is educational use only for the student, not the
  employer.
- **Open Research Use** — noncommercial academic or public-interest research
  conducted solely for public release of the findings.
- **Evaluation** — internal installation, modification, prototyping, and
  testing solely to decide whether Guardian meets your needs. You may publish
  evaluation findings or benchmarks and share standalone, unmodified copies of
  Guardian as released by the Licensor.

These permissions apply only while you comply with NCSL-1.0. They do not cover
use for or within an Organisation.

## When a commercial licence is required

Any use outside Permitted Use requires a commercial licence from the Licensor
**before that use begins**, even if no copy leaves your Organisation. That
includes:

- selling, offering for compensation, or commercially monetising Guardian, or
  supporting a paid or ad-supported product, service, or commercial training;
- developing a product or service (other than prototyping solely for
  Evaluation), corporate or commercial research and development outside
  Evaluation, or employee training;
- delivering a product, operational tool, customer deliverable, or
  confidential/exclusive results to a customer or sponsor;
- production deployment, ongoing organisational or institutional operations,
  institutional IT, or internal pilots;
- using Guardian on a workbench, in a test fixture, or in continuous
  integration to test, validate, or provide quality assurance for other
  software or hardware, or for ongoing engineering operations.

Nonprofit, educational, and government organisations are not exempt from the
commercial-licence requirement for these uses. See
[COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md) for how to ask about a
commercial licence.

## Distribution, forks, and modifications

If you distribute Guardian or a modification, NCSL-1.0 requires you to:

- include the licence and preserve copyright, attribution, and licensing
  notices;
- clearly identify changes you made (for a binary distribution, this may be in
  accompanying documentation, a notice file, or an about/legal screen);
- license any distributed modification to recipients on the NCSL-1.0 terms
  for that modification. You keep ownership of your modification, and you may
  keep private modifications private; separate software that merely calls,
  links to, or communicates with Guardian is not a modification;
- not remove, disable, or circumvent any licence key or technical licensing
  control; and
- comply with applicable export-control and economic-sanctions laws.

The NCSL-1.0 also limits patent rights and terminates patent permissions if you
bring a patent infringement claim alleging that Guardian, as provided by the
Licensor, infringes a patent. It does not grant any rights to the Guardian
name, logos, or other trademarks. Forks and modifications must use a distinct
name and must not suggest official endorsement or cause confusion with the
official release.

## Licence history

Releases published before this licence adoption were made available under the
MIT licence as stated in the repository README at that time. Those releases
remain available under MIT, and existing forks of those releases are not
retroactively relicensed. NCSL-1.0 applies to the licence files added at
adoption and to releases made from this adoption onward.

NCSL-1.0 is not listed in the SPDX licence list at the time of adoption, so
SPDX-style metadata uses `LicenseRef-NCSL-1.0` until an SPDX identifier is
available.

## Contributors and third-party components

- Contributions require acceptance of the [Contributor License Agreement
  (CLA)](CLA.md). The project uses hosted
  [CLA-Assistant](https://cla-assistant.io/) to collect signatures on pull
  requests. The CLA grants the Licensor the rights needed to license
  contributions under NCSL-1.0 and, where agreed, separate commercial terms.
  Contact <licensing@system32.uk> for a corporate CLA or if you have questions.
- The Gradle wrapper scripts in `agent-android` (`gradlew`, `gradlew.bat`) are
  licensed under Apache-2.0, as stated in their headers. Their notices must be
  retained.
- Vendor BIOS configuration payloads described in the
  [hardware baseline documentation](https://guardian-parental-controls.github.io/docs/latest/features/hardware-baseline/)
  (for example Dell CCTK, HP CMSL, Lenovo WMI helpers, and Surface SEMM) are
  licensed vendor binaries supplied by administrators. They are not part of
  Guardian's source code and are not redistributed under NCSL-1.0.
- Components with their own licence notices keep their own terms, as NCSL-1.0
  provides. Brand assets, logos, and trademarks are separate from the software
  licence and are not licensed for reuse by NCSL-1.0.

## Questions

For commercial licensing, contact Jordan Harvey at
<licensing@system32.uk>. For everything else, start with
[LICENSE.md](LICENSE.md).
