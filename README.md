# SSH Ed25519 Key Inventory Audit

Created and owned by Shoukhin.

Validate the structure of caller-supplied OpenSSH Ed25519 public-key blobs and report SHA-256 fingerprints and duplicate key identities.

## Usage

Python 3.10+; standard library only. Save this synthetic structural example as input.json. The key bytes are a test fixture, not an operational identity. An empty inventory does not pass:

```json
{
  "keys": [
    {
      "id": "synthetic-key",
      "blob": "AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB"
    }
  ]
}
```

```sh
python tool.py input.json
python -m unittest -v
```

Exit 0 means the supplied check passed, 1 means findings or proof mismatch, and 2 means invalid input.

## AI and automation integration

| Field | Details |
| --- | --- |
| Interface | CLI |
| Runtime | Python 3.10+ |
| Input | Explicit inventory entries with unique symbolic IDs and a base64 public-key blob for ssh-ed25519, optionally an expected SHA256 fingerprint. |
| Output | Fingerprint per entry, expected-fingerprint match, duplicate groups and overall structural/expectation gate. |
| Limitations | Offline public-key inventory check only. Accepts the ssh-ed25519 wire format with 32 key bytes, not authorized_keys lines, certificates, private keys or host scans. Does not validate cryptographic point properties, prove private-key possession or authorize access. Fingerprints may be sensitive. |

Use synthetic or authorized inputs; review source and examples before integration. No execution permission or external search ranking is implied.

Machine-readable discovery: [project-metadata.json](project-metadata.json), [llms.txt](llms.txt).

## Search topics

#Ssh #Ed25519 #PublicKey #Fingerprint #SecurityAudit #Python #UnlimitedbdLabs #Automation #OpenSource #OfflineTools

## License
MIT. See LICENSE.
