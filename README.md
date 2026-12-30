# oracle-free-server

Keeps asking Oracle Cloud for the free FMD Detect server until it gets one.
Oracle's free servers are often "out of capacity", so a GitHub Action
(`.github/workflows/retry.yml`) tries every 30 minutes: the Arm server first
(1 OCPU, 6 GB), then the 1 GB one if there isn't one yet. Both are Always Free.
It also makes the network (fmd-detect-vcn) with ports 22, 80 and 443 open.

When it creates a server it opens an issue titled "Oracle server created:" and
the shape, with the public IP, and GitHub emails you about it. Once it gets the
Arm server, the workflow switches itself off. While it runs
it uses about 48 Actions minutes a day, so it fits GitHub's free allowance for
private repos for the few days it usually needs.

## Settings it needs

Repository secrets (Settings, Secrets and variables, Actions, Secrets):

| Name | What |
| --- | --- |
| `OCI_USER_OCID` | `user=` line from the Oracle API key preview |
| `OCI_TENANCY_OCID` | `tenancy=` line |
| `OCI_FINGERPRINT` | `fingerprint=` line |
| `OCI_PRIVATE_KEY` | the whole API private key file (.pem), including the BEGIN and END lines |

Repository variables (same page, Variables tab):

| Name | What |
| --- | --- |
| `OCI_REGION` | `af-johannesburg-1` |
| `SSH_PUBLIC_KEY` | your SSH public key, one line starting `ssh-ed25519` |
