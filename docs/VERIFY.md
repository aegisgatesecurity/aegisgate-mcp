# Verify you're installing the real AegisGate MCP

*(verification card — every check below is something you can run yourself,
with commands; no trust in us required)*

The official MCP Registry lists 73,000+ servers with no trust data, no
moderation, and descriptions written by the publishers. Here is how to verify
you are installing the actual AegisGate MCP — the same way we verify anything:
check the bytes, not the branding.

## 1. The registry ID is exact

Our listing is `io.github.aegisgatesecurity/aegisgate-mcp` — published under
the `aegisgatesecurity` GitHub organization namespace. Any listing with a
similar name but a different namespace (`io.github.<someone-else>/…`) is not
us. Check the ID before you install, not the title.

## 2. The repository URL is exact

`https://github.com/aegisgatesecurity/aegisgate-mcp`

If the listing points anywhere else, it is not us. We have no mirrors, no
publishing forks, no separate "official" second repo.

## 3. Pin the OCI digest, not just the tag

The registry offers `ghcr.io/aegisgatesecurity/aegisgate-mcp:1.11.0`.
Verify what you pulled:

```sh
docker manifest inspect ghcr.io/aegisgatesecurity/aegisgate-mcp:1.11.0
```

Compare the digest against the same command run by anyone else — identical
digests are the same bytes, worldwide. A tag can be re-pointed; a digest
cannot.

## 4. Zero dependencies is checkable

Our `go.mod` declares no external modules — you can read it in ten seconds.
A "fork" or "improved" version of AegisGate MCP that suddenly has
dependencies is a different product.

## 5. We never ask for credentials through the MCP server

AegisGate MCP does not request API keys, tokens, or secrets to operate.
A tool that introduces itself as AegisGate and asks for your keys is the
attack, not the product.

## 6. Honesty receipts

When we withdrew our ML detection claims (2026-11-23), we documented it:
[docs/ML-WITHDRAWN.md](ML-WITHDRAWN.md). Any vendor's old claims are
discoverable the same way — check whether a security tool documents its own
withdrawals before you trust its current claims.

## 7. Compare the listing's date with the repo's latest release

A registry listing is a snapshot a publisher took once. The repository is
the living record. Check the listing's version and updated date against
the repo's latest release — if the listing is older, assume its claims are
older too. (Our own listing was 73 days and two versions behind the repo
while carrying a claim we had already withdrawn; the date delta was visible
the whole time.)

— AegisGate Security · "Secure every AI interaction. Prove it."
