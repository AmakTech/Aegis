# Aegis - Decentralized Identity Smart Contract

A comprehensive Clarity smart contract implementing Decentralized Identifiers (DIDs) and Self-Sovereign Identity (SSI) with verifiable credential management on the Stacks blockchain.

## Overview

Aegis provides a secure, decentralized identity management system that enables users to:
- Create and manage their own DIDs without relying on centralized authorities
- Issue and verify tamper-proof credentials
- Maintain complete control over their digital identity
- Enable privacy-preserving identity verification

## Core Features

### DID Management
- **Create DIDs**: Generate unique decentralized identifiers with cryptographic key pairs
- **Update DIDs**: Modify DID documents while maintaining ownership control
- **Deactivate DIDs**: Safely disable DIDs without permanent deletion
- **Controller Authorization**: Only DID controllers can modify their identities

### Verifiable Credentials
- **Schema Registration**: Define standardized credential types and formats
- **Credential Issuance**: Issue cryptographically signed credentials to DID holders
- **Credential Verification**: Validate credential authenticity, expiration, and revocation status
- **Selective Disclosure**: Present only required information during verification

### Security Features
- **Revocation Management**: Comprehensive credential revocation with audit trails
- **Expiration Handling**: Time-based credential validity with automatic expiration
- **Authorization Controls**: Multi-layer permission system for all operations
- **Input Validation**: Extensive validation prevents malicious inputs and edge cases

### Administrative Controls
- **Contract Governance**: Owner-controlled pause/unpause functionality
- **Audit Trails**: Complete history of all identity and credential operations
- **Performance Optimization**: Verification caching for improved efficiency

## Smart Contract Functions

### DID Operations

#### Create DID
```clarity
(create-did (did-id (string-ascii 64)) (public-key (string-ascii 128)) (metadata-uri (optional (string-ascii 256))))
```
Creates a new decentralized identifier with associated public key and optional metadata.

#### Update DID
```clarity
(update-did (did-id (string-ascii 64)) (new-public-key (string-ascii 128)) (new-metadata-uri (optional (string-ascii 256))))
```
Updates an existing DID's public key and metadata. Only callable by the DID controller.

#### Deactivate DID
```clarity
(deactivate-did (did-id (string-ascii 64)))
```
Deactivates a DID, preventing its use while preserving historical data.

### Credential Schema Management

#### Register Schema
```clarity
(register-schema (schema-id (string-ascii 32)) (schema-name (string-ascii 64)) (schema-version (string-ascii 16)))
```
Registers a new credential schema defining the structure and validation rules for credentials.

### Credential Lifecycle

#### Issue Credential
```clarity
(issue-credential (credential-id (string-ascii 64)) (holder-did (string-ascii 64)) (issuer-did (string-ascii 64)) (schema-id (string-ascii 32)) (expires-at (optional uint)) (credential-hash (string-ascii 64)) (signature (string-ascii 128)))
```
Issues a verifiable credential to a DID holder with cryptographic signature and optional expiration.

#### Revoke Credential
```clarity
(revoke-credential (credential-id (string-ascii 64)) (reason (string-ascii 128)))
```
Revokes a previously issued credential. Only callable by the original issuer.

#### Verify Credential
```clarity
(verify-credential (credential-id (string-ascii 64)))
```
Verifies a credential's validity, checking revocation status, expiration, and authenticity.

### Read-Only Functions

#### Get DID Document
```clarity
(get-did-document (did-id (string-ascii 64)))
```
Retrieves complete DID document including controller, keys, and metadata.

#### Get Credential
```clarity
(get-credential (credential-id (string-ascii 64)))
```
Returns detailed credential information including holder, issuer, and status.

#### Check Revocation Status
```clarity
(is-credential-revoked (credential-id (string-ascii 64)))
```
Checks if a specific credential has been revoked.

## Usage Examples

### Creating a New Identity
```clarity
;; Create a new DID for a user
(contract-call? .aegis create-did 
    "did:stacks:user123abc" 
    "04a1b2c3d4e5f6...public-key-hex" 
    (some "https://example.com/user123/metadata"))
```

### Issuing Educational Credentials
```clarity
;; Register education schema
(contract-call? .aegis register-schema 
    "edu-degree" 
    "University Degree" 
    "1.0")

;; Issue a degree credential
(contract-call? .aegis issue-credential 
    "degree-001-2024" 
    "did:stacks:student456" 
    "did:stacks:university789" 
    "edu-degree" 
    (some u2040000) ;; expires at block height 2040000
    "hash-of-credential-data" 
    "cryptographic-signature")
```

### Verifying Identity
```clarity
;; Verify a credential for authentication
(contract-call? .aegis verify-credential "degree-001-2024")

;; Returns: {valid: true, holder-did: "did:stacks:student456", ...}
```

## Architecture

### Data Structures

The contract maintains several key data maps:

- **DID Registry**: Stores DID documents with controllers, keys, and metadata
- **Credential Schemas**: Defines valid credential types and structures  
- **Verifiable Credentials**: Contains issued credentials with signatures and metadata
- **Revocation Registry**: Tracks revoked credentials with timestamps and reasons
- **Verification Cache**: Optimizes repeated verification operations

### Security Model

Aegis implements a multi-layered security approach:

1. **Ownership Control**: Only DID controllers can modify their identities
2. **Issuer Authorization**: Only credential issuers can revoke their credentials  
3. **Input Validation**: All parameters validated before processing
4. **State Consistency**: Prevents invalid state transitions
5. **Administrative Oversight**: Contract owner can pause operations if needed

## Integration Guide

### For Identity Providers
1. Deploy the Aegis contract to your Stacks environment
2. Register your organization's DID using `create-did`
3. Define credential schemas for your use cases
4. Issue credentials to users through the `issue-credential` function

### For Verifiers
1. Call `verify-credential` with the credential ID to check validity
2. Parse the returned data to extract holder information
3. Cross-reference with your authorization policies
4. Cache verification results for performance if needed

### For DID Holders
1. Create your DID through a trusted interface
2. Receive credentials from authorized issuers
3. Present credential IDs during verification processes
4. Manage your identity by updating keys and metadata as needed

## Error Handling

The contract uses descriptive error codes for debugging:

- `u401`: Unauthorized operation
- `u404`: Resource not found  
- `u409`: Resource already exists
- `u400`: Invalid input parameters
- `u410`: Credential expired
- `u411`: Credential revoked
- `u412`: Invalid signature

## Performance Considerations

- **Verification Caching**: Recent verifications cached for improved performance
- **Efficient Data Structures**: Optimized map structures for fast lookups
- **Minimal On-Chain Data**: Only essential data stored on-chain
- **Batch Operations**: Design supports future batch processing extensions

## Compliance and Standards

Aegis aligns with emerging Web3 identity standards:

- **W3C DID Core**: Compatible with standard DID document structure
- **Verifiable Credentials**: Implements VC data model principles
- **Self-Sovereign Identity**: Enables user-controlled identity management
- **Zero-Knowledge Ready**: Architecture supports ZK-proof integration

## Future Enhancements

Planned improvements include:

- **Biometric Integration**: Support for biometric-bound credentials
- **Cross-Chain Identity**: Interoperability with other blockchain networks
- **Zero-Knowledge Proofs**: Privacy-preserving verification methods
- **Delegation Mechanisms**: Temporary credential delegation capabilities
- **Advanced Governance**: Decentralized governance for schema standards