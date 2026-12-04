# Evidence: review package, deployment and acceptance criteria

Recorded on 2026-12-04 for tasks 2.3 and 4.3. The evidence was measured on that day. Run identifiers and commits are in the text so that anyone can repeat the checks.

## 2.3 Review package and content review

**Review package.** The workflow `.github/workflows/docs.yml` uploads the artifact `docs-review-package` on every run. The artifact existed before the maintainer approved the deployment. The first run on `main` that made it was run 47284681919 (06:52 UTC). The variable `DOCS_DEPLOY_APPROVED` was set at 07:00:44 UTC. The artifact of run 47358932549 (commit `fa54805`) was measured for this record:

| Item | Result |
| --- | --- |
| `publish-allowlist.txt` | 31 entries. It is identical to `site/publish-allowlist.txt` in the repository. |
| `build/docs` | 31 built pages, one for each allowlist entry. |
| `link-report.json` | 862 links: 652 to published pages and 210 rewritten to GitHub. The source revision is `fa54805e00b5`, a commit that exists on GitHub. |
| Broken links | 0. A broken link, a broken anchor or a missing target fails the build, so a successful run has none. |

**Content review.** These checks covered the 31 published files, `README.md` and `docs/architecture/model.c4`:

- **Allowlist categories.** The list has the root documents (`ARCHITECTURE.md`, `vision.md`), the documentation index and guides, the operator and integration guides, the provider authoring and protocol documents, and the development, charts, images and releases documents.
- **Excluded.** Research notes, historical validation records, the release-readiness record, agent routing and the changelog are not in the list. They are absent from the live sitemap and return 404.
- **Secrets.** A scan for private keys, GitHub tokens, AWS access keys, Slack tokens, JSON Web Tokens and `password:` assignments found nothing. The scan was tested first: it finds a key that was planted in a temporary file.
- **Contact details and hosts.** The only email-like string is the placeholder `bundle-release@konstapel.example.test`. The only internal-looking hosts are the placeholders `example.internal` and `acme.internal`. There are no personal addresses and no real internal hosts.
- **Status wording.** Documents keep their implementation-status words. The architecture views state `implemented`, `partial` or `planned` in the text of every box.
- **Known gaps at publication.** Several provider documents are out of date about external providers (`external-provider-protocol.md`, `external-provider-quickstart.md`, `docs/README.md` and `assessment-providers.md`). The provider workstream owns them. The documents are not yet in ASD-STE100 style. That work is the change `adopt-asd-ste100-documentation`.

**Approval.** The maintainer set `DOCS_DEPLOY_APPROVED=true` at 07:00:44 UTC. In the session, the maintainer chose "Deploy now, as is" with the knowledge that the placeholder architecture page and the pre-STE text would be public. Automation never set or changed the variable. Tests in `scripts/ci/test_acceptance.py` check that no workflow or script sets it.

## 4.3 Live site and automatic deployment

**Live site.** Checked from the public internet:

| Check | Result |
| --- | --- |
| `https://backend-bunny.github.io/Konstapel/` and `/architecture/` | 200 |
| `/docs/ARCHITECTURE/`, `/docs/vision/`, `/docs/docs/`, `/docs/docs/architecture/` | 200 |
| `/architecture/` in a browser | 4 interactive LikeC4 viewers, in light and dark |
| `/spike/` | redirects to `/architecture/` (title "Architecture views") |
| `sitemap.xml` | 34 entries, none for an excluded page |
| `/docs/docs/research/next-policy-bundle`, `/docs/docs/release-readiness` | 404 |
| A GitHub link in a published page | points to the deployed commit, and the file exists at that commit |

**Automatic deployment.** Documentation updates deploy without more steps. Five `docs` workflow runs on pushes to `main` ran the `deploy` job and succeeded: 47327398181, 47328539606, 47354705333, 47354992581 and 47358932549. Pull requests build and upload the review package, and their `deploy` job is skipped.

## Acceptance criteria of the design

| Criterion | Evidence |
| --- | --- |
| A LikeC4 view renders and navigates under `/Konstapel/` | Live `/architecture/` renders four viewers. Navigation was tested in the spike (task 1.1). |
| Clean build with a frozen lockfile. Broken links fail. | Clean-clone builds (tasks 1.2 and 3.1). Negative tests for a broken link, a broken anchor and an invalid model. |
| Pull requests build and do not deploy. `main` deploys with only the documented permissions. | `docs.yml` runs on pull requests with the deploy job skipped. Tests pin the permission scope. |
| Pages match the allowlist. README, ARCHITECTURE.md and the docs index link to the site. | 31 entries and 31 built pages. The three documents link to the live site. |
| Docs-, model- and site-only changes skip live acceptance. Mixed runtime changes do not. | Classifier tests (task 3.3). Pull requests #468 and #470 skipped the live matrix. |
| Contributor documents cover authoring, preview, base path, gate, rollback and dependencies. | `docs/architecture/README.md` (task 4.1). |
| Excluded sections are absent. Status notices stay visible. OpenSpec links go to GitHub. | Sitemap and 404 checks above. 210 links rewritten to GitHub at the source revision. |
| The deploy job waits for the maintainer. A review package exists before approval. Later updates deploy automatically. | Artifact from 06:52 UTC, variable at 07:00:44 UTC, five automatic deploys. |
| Renovate updates the manifest and lockfile together, and the site build runs on those updates. | Configuration, validator and a local dry run (task 3.4). The `checks` job builds the site on every pull request. **Not yet seen on a real Renovate pull request.** |
| Logos are copied at build time. No committed duplicates. | Task 2.4 evidence: clean-clone build, no tracked copies, byte-identical logos. |
| The C4 views distinguish implemented, partial and planned. | Reviewed in light and dark (tasks 2.1, 2.2 and 3.1). Status is in the text of every box. The dashed border is a second, subtle signal. |
| `add-architecture-diagrams` has no SVG requirement. | Task 4.2. The change is complete (6 of 6 tasks). |
