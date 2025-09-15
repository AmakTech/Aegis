;; Aegis - Decentralized Identity (DID) Smart Contract
;; Self-sovereign identity with credential verification
;; Built with security-first approach using Clarity best practices

;; Error constants - using descriptive error codes
(define-constant ERR-UNAUTHORIZED (err u401))
(define-constant ERR-NOT-FOUND (err u404))
(define-constant ERR-ALREADY-EXISTS (err u409))
(define-constant ERR-INVALID-INPUT (err u400))
(define-constant ERR-CREDENTIAL-EXPIRED (err u410))
(define-constant ERR-CREDENTIAL-REVOKED (err u411))
(define-constant ERR-INVALID-SIGNATURE (err u412))

;; Contract owner
(define-constant CONTRACT-OWNER tx-sender)

;; Data structures for DID management
(define-map did-registry
    { did-id: (string-ascii 64) }
    {
        controller: principal,
        created-at: uint,
        updated-at: uint,
        active: bool,
        public-key: (string-ascii 128),
        metadata-uri: (optional (string-ascii 256))
    }
)

;; Credential schema registry
(define-map credential-schemas
    { schema-id: (string-ascii 32) }
    {
        issuer: principal,
        schema-name: (string-ascii 64),
        schema-version: (string-ascii 16),
        created-at: uint,
        active: bool
    }
)

;; Verifiable credentials storage
(define-map verifiable-credentials
    { credential-id: (string-ascii 64) }
    {
        holder-did: (string-ascii 64),
        issuer-did: (string-ascii 64),
        schema-id: (string-ascii 32),
        issued-at: uint,
        expires-at: (optional uint),
        revoked: bool,
        credential-hash: (string-ascii 64),
        signature: (string-ascii 128)
    }
)

;; Revocation registry
(define-map revocation-registry
    { credential-id: (string-ascii 64) }
    {
        revoked-by: principal,
        revoked-at: uint,
        reason: (string-ascii 128)
    }
)

;; Verification results cache (optional for performance)
(define-map verification-cache
    { credential-id: (string-ascii 64) }
    {
        verified: bool,
        verified-at: uint,
        verifier: principal
    }
)

;; DID counter for generating unique DIDs
(define-data-var did-counter uint u0)

;; Contract configuration
(define-data-var contract-paused bool false)

;; Private helper functions

;; Validate DID format (basic validation)
(define-private (is-valid-did (did-id (string-ascii 64)))
    (and 
        (> (len did-id) u10)
        (< (len did-id) u65)
    )
)

;; Validate principal is not null
(define-private (is-valid-principal (p principal))
    (not (is-eq p 'ST000000000000000000002AMW42H))
)

;; Check if contract is not paused
(define-private (is-contract-active)
    (not (var-get contract-paused))
)

;; Get current block height as timestamp
(define-private (get-current-time)
    stacks-block-height
)

;; Check if credential is expired
(define-private (is-credential-expired (expires-at (optional uint)))
    (match expires-at
        expiry (>= (get-current-time) expiry)
        false
    )
)

;; Public functions for DID management

;; Create a new DID
(define-public (create-did 
    (did-id (string-ascii 64)) 
    (public-key (string-ascii 128))
    (metadata-uri (optional (string-ascii 256))))
    (begin
        ;; Validate inputs
        (asserts! (is-contract-active) ERR-UNAUTHORIZED)
        (asserts! (is-valid-did did-id) ERR-INVALID-INPUT)
        (asserts! (> (len public-key) u0) ERR-INVALID-INPUT)
        (asserts! (is-valid-principal tx-sender) ERR-UNAUTHORIZED)
        
        ;; Check DID doesn't already exist
        (asserts! (is-none (map-get? did-registry {did-id: did-id})) ERR-ALREADY-EXISTS)
        
        ;; Create DID entry
        (map-set did-registry
            {did-id: did-id}
            {
                controller: tx-sender,
                created-at: (get-current-time),
                updated-at: (get-current-time),
                active: true,
                public-key: public-key,
                metadata-uri: metadata-uri
            }
        )
        
        ;; Increment counter
        (var-set did-counter (+ (var-get did-counter) u1))
        
        (ok did-id)
    )
)

;; Update DID (only by controller)
(define-public (update-did 
    (did-id (string-ascii 64))
    (new-public-key (string-ascii 128))
    (new-metadata-uri (optional (string-ascii 256))))
    (let ((did-data (unwrap! (map-get? did-registry {did-id: did-id}) ERR-NOT-FOUND)))
        ;; Validate authorization
        (asserts! (is-contract-active) ERR-UNAUTHORIZED)
        (asserts! (is-eq tx-sender (get controller did-data)) ERR-UNAUTHORIZED)
        (asserts! (get active did-data) ERR-NOT-FOUND)
        (asserts! (> (len new-public-key) u0) ERR-INVALID-INPUT)
        
        ;; Update DID
        (map-set did-registry
            {did-id: did-id}
            (merge did-data {
                public-key: new-public-key,
                metadata-uri: new-metadata-uri,
                updated-at: (get-current-time)
            })
        )
        
        (ok true)
    )
)

;; Deactivate DID (only by controller)
(define-public (deactivate-did (did-id (string-ascii 64)))
    (let ((did-data (unwrap! (map-get? did-registry {did-id: did-id}) ERR-NOT-FOUND)))
        ;; Validate authorization
        (asserts! (is-contract-active) ERR-UNAUTHORIZED)
        (asserts! (is-eq tx-sender (get controller did-data)) ERR-UNAUTHORIZED)
        (asserts! (get active did-data) ERR-NOT-FOUND)
        
        ;; Deactivate DID
        (map-set did-registry
            {did-id: did-id}
            (merge did-data {
                active: false,
                updated-at: (get-current-time)
            })
        )
        
        (ok true)
    )
)

;; Register a credential schema
(define-public (register-schema 
    (schema-id (string-ascii 32))
    (schema-name (string-ascii 64))
    (schema-version (string-ascii 16)))
    (begin
        ;; Validate inputs
        (asserts! (is-contract-active) ERR-UNAUTHORIZED)
        (asserts! (> (len schema-id) u0) ERR-INVALID-INPUT)
        (asserts! (> (len schema-name) u0) ERR-INVALID-INPUT)
        (asserts! (> (len schema-version) u0) ERR-INVALID-INPUT)
        
        ;; Check schema doesn't exist
        (asserts! (is-none (map-get? credential-schemas {schema-id: schema-id})) ERR-ALREADY-EXISTS)
        
        ;; Register schema
        (map-set credential-schemas
            {schema-id: schema-id}
            {
                issuer: tx-sender,
                schema-name: schema-name,
                schema-version: schema-version,
                created-at: (get-current-time),
                active: true
            }
        )
        
        (ok schema-id)
    )
)

;; Issue a verifiable credential
(define-public (issue-credential 
    (credential-id (string-ascii 64))
    (holder-did (string-ascii 64))
    (issuer-did (string-ascii 64))
    (schema-id (string-ascii 32))
    (expires-at (optional uint))
    (credential-hash (string-ascii 64))
    (signature (string-ascii 128)))
    (let (
        (issuer-data (unwrap! (map-get? did-registry {did-id: issuer-did}) ERR-NOT-FOUND))
        (holder-data (unwrap! (map-get? did-registry {did-id: holder-did}) ERR-NOT-FOUND))
        (schema-data (unwrap! (map-get? credential-schemas {schema-id: schema-id}) ERR-NOT-FOUND))
    )
        ;; Validate inputs and authorization
        (asserts! (is-contract-active) ERR-UNAUTHORIZED)
        (asserts! (is-eq tx-sender (get controller issuer-data)) ERR-UNAUTHORIZED)
        (asserts! (get active issuer-data) ERR-NOT-FOUND)
        (asserts! (get active holder-data) ERR-NOT-FOUND)
        (asserts! (get active schema-data) ERR-NOT-FOUND)
        (asserts! (> (len credential-hash) u0) ERR-INVALID-INPUT)
        (asserts! (> (len signature) u0) ERR-INVALID-INPUT)
        
        ;; Check credential doesn't exist
        (asserts! (is-none (map-get? verifiable-credentials {credential-id: credential-id})) ERR-ALREADY-EXISTS)
        
        ;; Validate expiration
        (match expires-at
            expiry (asserts! (> expiry (get-current-time)) ERR-INVALID-INPUT)
            true
        )
        
        ;; Issue credential
        (map-set verifiable-credentials
            {credential-id: credential-id}
            {
                holder-did: holder-did,
                issuer-did: issuer-did,
                schema-id: schema-id,
                issued-at: (get-current-time),
                expires-at: expires-at,
                revoked: false,
                credential-hash: credential-hash,
                signature: signature
            }
        )
        
        (ok credential-id)
    )
)

;; Revoke a credential
(define-public (revoke-credential 
    (credential-id (string-ascii 64))
    (reason (string-ascii 128)))
    (let ((credential-data (unwrap! (map-get? verifiable-credentials {credential-id: credential-id}) ERR-NOT-FOUND)))
        ;; Get issuer DID data
        (let ((issuer-data (unwrap! (map-get? did-registry {did-id: (get issuer-did credential-data)}) ERR-NOT-FOUND)))
            ;; Validate authorization (only issuer can revoke)
            (asserts! (is-contract-active) ERR-UNAUTHORIZED)
            (asserts! (is-eq tx-sender (get controller issuer-data)) ERR-UNAUTHORIZED)
            (asserts! (not (get revoked credential-data)) ERR-CREDENTIAL-REVOKED)
            
            ;; Revoke credential
            (map-set verifiable-credentials
                {credential-id: credential-id}
                (merge credential-data {revoked: true})
            )
            
            ;; Add to revocation registry
            (map-set revocation-registry
                {credential-id: credential-id}
                {
                    revoked-by: tx-sender,
                    revoked-at: (get-current-time),
                    reason: reason
                }
            )
            
            (ok true)
        )
    )
)

;; Verify a credential
(define-public (verify-credential (credential-id (string-ascii 64)))
    (let ((credential-data (unwrap! (map-get? verifiable-credentials {credential-id: credential-id}) ERR-NOT-FOUND)))
        ;; Check if credential is valid
        (asserts! (is-contract-active) ERR-UNAUTHORIZED)
        (asserts! (not (get revoked credential-data)) ERR-CREDENTIAL-REVOKED)
        (asserts! (not (is-credential-expired (get expires-at credential-data))) ERR-CREDENTIAL-EXPIRED)
        
        ;; Cache verification result
        (map-set verification-cache
            {credential-id: credential-id}
            {
                verified: true,
                verified-at: (get-current-time),
                verifier: tx-sender
            }
        )
        
        (ok {
            valid: true,
            holder-did: (get holder-did credential-data),
            issuer-did: (get issuer-did credential-data),
            issued-at: (get issued-at credential-data),
            expires-at: (get expires-at credential-data)
        })
    )
)

;; Read-only functions

;; Get DID document
(define-read-only (get-did-document (did-id (string-ascii 64)))
    (map-get? did-registry {did-id: did-id})
)

;; Get credential details
(define-read-only (get-credential (credential-id (string-ascii 64)))
    (map-get? verifiable-credentials {credential-id: credential-id})
)

;; Get schema details
(define-read-only (get-schema (schema-id (string-ascii 32)))
    (map-get? credential-schemas {schema-id: schema-id})
)

;; Check if credential is revoked
(define-read-only (is-credential-revoked (credential-id (string-ascii 64)))
    (match (map-get? verifiable-credentials {credential-id: credential-id})
        credential-data (get revoked credential-data)
        false
    )
)

;; Get revocation details
(define-read-only (get-revocation-details (credential-id (string-ascii 64)))
    (map-get? revocation-registry {credential-id: credential-id})
)

;; Get verification cache
(define-read-only (get-verification-cache (credential-id (string-ascii 64)))
    (map-get? verification-cache {credential-id: credential-id})
)

;; Get total DID count
(define-read-only (get-did-count)
    (var-get did-counter)
)

;; Administrative functions (only contract owner)

;; Pause contract
(define-public (pause-contract)
    (begin
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-UNAUTHORIZED)
        (var-set contract-paused true)
        (ok true)
    )
)

;; Unpause contract
(define-public (unpause-contract)
    (begin
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-UNAUTHORIZED)
        (var-set contract-paused false)
        (ok true)
    )
)

;; Check if contract is paused
(define-read-only (is-paused)
    (var-get contract-paused)
)