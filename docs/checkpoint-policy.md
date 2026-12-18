# Verifying log checkpoints

Keep the expected log origin and log key together in trusted configuration.
When a checkpoint arrives, parse it, verify the note signatures and confirm that
the origin matches the configured log identity.

```php
use K2gl\SignedNote\Checkpoint;
use K2gl\SignedNote\NoteVerifier;
use K2gl\SignedNote\VerifierKey;

$checkpoint = Checkpoint::parse($envelope);
$key = VerifierKey::ed25519($expectedOrigin, $trustedPublicKey);
$checkpoint->verify(new NoteVerifier($key));

if ($checkpoint->origin !== $expectedOrigin) {
    throw new UnexpectedValueException('Unexpected log origin');
}
```

When preserving a previous trusted checkpoint, reject a smaller tree size or a
different root at the same size. For a larger tree, verify a Merkle consistency
proof to establish that the new tree extends the old one. To check a particular
log entry, verify its inclusion proof against the authenticated checkpoint root.

The [README](../README.md#checkpoints) describes the key formats for Rekor v1 and
v2. Use the appropriate format for the selected log.
