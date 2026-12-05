# Engineering baseline — 0.1.0-alpha.1

**Unreleased. Not an approved candidate.** Documentation follows a repository review of source commit [135de9d](https://github.com/HGUET/hguet/commit/135de9dc7d539b68eb2d3995c50852812a86bb3d). Record fresh exact-source results before qualification.

Observed baseline (2026-12-05 UTC+01):

| Source | Check | Observation |
| --- | --- | --- |
| 135de9d | [Legacy runtime](https://github.com/HGUET/hguet/actions/runs/47444560804) | Workflow success |
| 135de9d | [Native runtime](https://github.com/HGUET/hguet/actions/runs/47444560864) | Failed at fmt; later build/execution/audit steps skipped |
| 79108b9 | [Native runtime](https://github.com/HGUET/hguet/actions/runs/47437462630) | Build and 120 SDK/15 core execution cases passed their step; separate dependency audit failed |
| 79108b9 | [Supply chain](https://github.com/HGUET/hguet/actions/runs/47437462770) | Success for that source, not a pass of native runtime graph |
| d16457a | [Performance](https://github.com/HGUET/hguet/actions/runs/47434516749) / [ASan fuzz](https://github.com/HGUET/hguet/actions/runs/47434516429) | Success on older source only |

The new four-case authority-runtime command is not wired into the workflow or qualified. Native dependency failure needs the actual audit artifact; a logged yanked-package warning alone is not a diagnosis of the lockfile. No prior result qualifies a new commit.

Immediate work: qualify signer retirement and benchmark v3; resolve the independent native-runtime audit findings before further migration. The authority execution subset passed at 167b869; that run's dependency audit failed. No release tag, binary publication or certification.

See [release gates](RELEASE_GATES.md).
