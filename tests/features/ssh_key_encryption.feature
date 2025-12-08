Feature: SSH Key Encryption
  As a circle steward
  I want to encrypt circle keys for recipients using their SSH public keys
  So that invitation requires no manual key exchange

  Background:
    Given a random circle key

  Scenario: Encrypt circle key for recipient SSH public key
    Given an Ed25519 SSH key pair for "alice"
    When I encrypt the circle key for alice's public key
    Then the result is an encrypted blob
    And the blob is different from the original key

  Scenario: Decrypt circle key with local SSH private key
    Given an Ed25519 SSH key pair for "alice"
    And the circle key is encrypted for alice's public key
    When alice decrypts with her private key
    Then the decrypted key matches the original circle key

  Scenario: Wrong private key fails to decrypt
    Given an Ed25519 SSH key pair for "alice"
    And an Ed25519 SSH key pair for "bob"
    And the circle key is encrypted for alice's public key
    When bob tries to decrypt with his private key
    Then decryption fails with an error

  Scenario: Derive per-circle symmetric key from master secret
    Given a master secret
    When I derive keys for "circle-victor" and "circle-chora"
    Then the derived keys are different
    And each key is 32 bytes

  Scenario: Same inputs produce same derived key
    Given a master secret
    When I derive the key for "circle-victor" twice
    Then both derived keys are identical

  Scenario: Ed25519 key converts to X25519 for encryption
    Given an Ed25519 SSH key pair for "alice"
    When I convert alice's key to X25519
    Then the conversion succeeds
    And the X25519 public key is 32 bytes
