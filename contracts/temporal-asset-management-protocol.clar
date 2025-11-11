;; Decentralized Temporal Asset Management Protocol

;; System authority principal
(define-constant protocol-administrator tx-sender)

;; Error code definitions
(define-constant ERR_UNAUTHORIZED_ACCESS (err u300))
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_DUPLICATE_RECORD (err u302))
(define-constant ERR_INVALID_INPUT (err u303))
(define-constant ERR_LIMIT_EXCEEDED (err u304))
(define-constant ERR_INVALID_STATE (err u305))
(define-constant ERR_PRINCIPAL_MISMATCH (err u306))
(define-constant ERR_FORMAT_INVALID (err u307))
(define-constant ERR_OPERATION_DENIED (err u308))

;; Sequential identifier trackers
(define-data-var asset-id-sequence uint u0)
(define-data-var timelock-id-sequence uint u0)
(define-data-var approval-id-sequence uint u0)
(define-data-var alert-id-sequence uint u0)
(define-data-var audit-id-sequence uint u0)
(define-data-var backup-id-sequence uint u0)

;; Primary asset storage map
(define-map asset-records
  { asset-id: uint }
  {
    asset-label: (string-ascii 64),
    owner-principal: principal,
    weight-factor: uint,
    created-at-block: uint,
    metadata-string: (string-ascii 128),
    tag-list: (list 10 (string-ascii 32))
  }
)


;; Public function to update asset properties
(define-public (update-asset-properties 
  (asset-id uint)
  (new-label (string-ascii 64))
  (new-weight uint)
  (new-metadata (string-ascii 128))
  (new-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (existing-asset (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (does-asset-exist asset-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-principal existing-asset) tx-sender) ERR_INVALID_STATE)
    (asserts! (is-label-valid new-label asset-id) ERR_INVALID_INPUT)
    (asserts! (> new-weight u0) ERR_LIMIT_EXCEEDED)
    (asserts! (< new-weight u1000000000) ERR_LIMIT_EXCEEDED)
    (asserts! (is-metadata-valid new-metadata) ERR_INVALID_INPUT)
    (asserts! (are-tags-valid new-tags) ERR_FORMAT_INVALID)

    (map-set asset-records
      { asset-id: asset-id }
      (merge existing-asset { 
        asset-label: new-label, 
        weight-factor: new-weight, 
        metadata-string: new-metadata, 
        tag-list: new-tags 
      })
    )
    (ok true)
  )
)

;; Public function to create time-based lock
(define-public (create-timelock 
  (asset-id uint)
  (unlock-start-block uint)
  (unlock-end-block uint)
  (lock-reason (string-ascii 64))
)
  (let
    (
      (target-asset (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_RECORD_NOT_FOUND))
      (current-block block-height)
      (new-lock-id (+ (var-get timelock-id-sequence) u1))
    )
    (asserts! (does-asset-exist asset-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-principal target-asset) tx-sender) ERR_PRINCIPAL_MISMATCH)
    (asserts! (< unlock-start-block unlock-end-block) ERR_LIMIT_EXCEEDED)
    (asserts! (> unlock-start-block current-block) ERR_INVALID_STATE)
    (asserts! (> (len lock-reason) u0) ERR_INVALID_INPUT)
    (asserts! (< (len lock-reason) u65) ERR_INVALID_INPUT)

    (map-insert timelock-records
      { lock-id: new-lock-id }
      {
        locked-asset: asset-id,
        lock-creator: tx-sender,
        unlock-start-block: unlock-start-block,
        unlock-end-block: unlock-end-block,
        lock-reason: lock-reason,
        is-active: true,
        created-at-block: current-block
      }
    )

    (var-set timelock-id-sequence new-lock-id)
    (ok new-lock-id)
  )
)

;; Public function to execute multi-signature approval
(define-public (execute-approval-process 
  (approval-type (string-ascii 32))
  (target-asset uint)
  (secret-code uint)
  (verification-hash (string-ascii 128))
)
  (let
    (
      (new-approval-id (+ (var-get approval-id-sequence) u1))
      (current-block block-height)
      (required-code u123456)
    )
    (asserts! (does-asset-exist target-asset) ERR_RECORD_NOT_FOUND)
    (asserts! (> (len approval-type) u0) ERR_INVALID_INPUT)
    (asserts! (< (len approval-type) u33) ERR_INVALID_INPUT)
    (asserts! (is-eq secret-code required-code) ERR_PRINCIPAL_MISMATCH)
    (asserts! (> (len verification-hash) u0) ERR_INVALID_INPUT)
    (asserts! (< (len verification-hash) u129) ERR_INVALID_INPUT)

    (map-insert approval-records
      { approval-id: new-approval-id }
      {
        approver-principal: tx-sender,
        approval-type: approval-type,
        target-asset: target-asset,
        approved-at-block: current-block,
        is-confirmed: true,
        verification-hash: verification-hash
      }
    )

    (var-set approval-id-sequence new-approval-id)
    (ok new-approval-id)
  )
)

;; Public function to report security alert
(define-public (report-security-alert 
  (flagged-principal principal)
  (alert-type (string-ascii 32))
  (severity-level uint)
  (evidence-hash (string-ascii 64))
)
  (let
    (
      (new-alert-id (+ (var-get alert-id-sequence) u1))
      (current-block block-height)
      (max-severity u10)
    )
    (asserts! (> (len alert-type) u0) ERR_INVALID_INPUT)
    (asserts! (< (len alert-type) u33) ERR_INVALID_INPUT)
    (asserts! (> severity-level u0) ERR_LIMIT_EXCEEDED)
    (asserts! (<= severity-level max-severity) ERR_LIMIT_EXCEEDED)
    (asserts! (> (len evidence-hash) u0) ERR_INVALID_INPUT)
    (asserts! (< (len evidence-hash) u65) ERR_INVALID_INPUT)

    (var-set alert-id-sequence new-alert-id)
    (ok new-alert-id)
  )
)

;; Public function to log audit event
(define-public (log-audit-event 
  (asset-id uint) 
  (audit-type (string-ascii 32))
  (audit-passed bool)
)
  (let
    (
      (new-audit-id (+ (var-get audit-id-sequence) u1))
      (current-block block-height)
    )
    (asserts! (does-asset-exist asset-id) ERR_RECORD_NOT_FOUND)
    (asserts! (> (len audit-type) u0) ERR_INVALID_INPUT)
    (asserts! (< (len audit-type) u33) ERR_INVALID_INPUT)

    (var-set audit-id-sequence new-audit-id)
    (ok new-audit-id)
  )
)

;; Public function to create backup snapshot
(define-public (create-backup-snapshot 
  (asset-id uint)
  (hash-signature (string-ascii 64))
  (storage-location (string-ascii 128))
  (recovery-principal principal)
)
  (let
    (
      (target-asset (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_RECORD_NOT_FOUND))
      (new-backup-id (+ (var-get backup-id-sequence) u1))
      (current-block block-height)
    )
    (asserts! (does-asset-exist asset-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or 
      (is-eq (get owner-principal target-asset) tx-sender)
      (is-eq tx-sender protocol-administrator)
    ) ERR_PRINCIPAL_MISMATCH)
    (asserts! (> (len hash-signature) u0) ERR_INVALID_INPUT)
    (asserts! (< (len hash-signature) u65) ERR_INVALID_INPUT)
    (asserts! (> (len storage-location) u0) ERR_INVALID_INPUT)
    (asserts! (< (len storage-location) u129) ERR_INVALID_INPUT)

    (var-set backup-id-sequence new-backup-id)
    (ok new-backup-id)
  )
)

;; Public function to activate emergency freeze
(define-public (activate-freeze (asset-id uint) (freeze-reason (string-ascii 64)))
  (let
    (
      (target-asset (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_RECORD_NOT_FOUND))
      (current-block block-height)
    )
    (asserts! (does-asset-exist asset-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or 
      (is-eq tx-sender protocol-administrator)
      (is-eq (get owner-principal target-asset) tx-sender)
    ) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len freeze-reason) u0) ERR_INVALID_INPUT)
    (asserts! (< (len freeze-reason) u65) ERR_INVALID_INPUT)

    (map-insert freeze-records
      { asset-id: asset-id }
      {
        freezer-principal: tx-sender,
        frozen-at-block: current-block,
        freeze-reason: freeze-reason,
        is-frozen: true
      }
    )
    (ok true)
  )
)

;; Access control mapping
(define-map owner-access-rights
  { asset-id: uint, owner-principal: principal }
  { has-access: bool }
)

;; Time-based lock storage
(define-map timelock-records
  { lock-id: uint }
  {
    locked-asset: uint,
    lock-creator: principal,
    unlock-start-block: uint,
    unlock-end-block: uint,
    lock-reason: (string-ascii 64),
    is-active: bool,
    created-at-block: uint
  }
)

;; Multi-signature approval storage
(define-map approval-records
  { approval-id: uint }
  {
    approver-principal: principal,
    approval-type: (string-ascii 32),
    target-asset: uint,
    approved-at-block: uint,
    is-confirmed: bool,
    verification-hash: (string-ascii 128)
  }
)

;; Security alert storage
(define-map alert-records
  { alert-id: uint }
  {
    flagged-principal: principal,
    reporter-principal: principal,
    alert-type: (string-ascii 32),
    severity-level: uint,
    detected-at-block: uint,
    evidence-hash: (string-ascii 64),
    under-investigation: bool
  }
)

;; Audit trail storage
(define-map audit-records
  { audit-id: uint }
  {
    audited-asset: uint,
    auditor-principal: principal,
    audit-type: (string-ascii 32),
    audited-at-block: uint,
    audit-passed: bool,
    session-block: uint
  }
)

;; Backup snapshot storage
(define-map backup-records
  { backup-id: uint }
  {
    source-asset: uint,
    backup-creator: principal,
    hash-signature: (string-ascii 64),
    storage-location: (string-ascii 128),
    recovery-principal: principal,
    backed-up-at-block: uint,
    integrity-verified: bool,
    integrity-score: uint
  }
)

;; Emergency freeze storage
(define-map freeze-records
  { asset-id: uint }
  {
    freezer-principal: principal,
    frozen-at-block: uint,
    freeze-reason: (string-ascii 64),
    is-frozen: bool
  }
)

;; Helper function to check asset existence
(define-private (does-asset-exist (asset-id uint))
  (is-some (map-get? asset-records { asset-id: asset-id }))
)

;; Helper function to verify ownership
(define-private (is-asset-owner (asset-id uint) (owner-principal principal))
  (match (map-get? asset-records { asset-id: asset-id })
    asset-data (is-eq (get owner-principal asset-data) owner-principal)
    false
  )
)

;; Helper function to get weight factor
(define-private (get-asset-weight (asset-id uint))
  (default-to u0
    (get weight-factor
      (map-get? asset-records { asset-id: asset-id })
    )
  )
)

;; Helper function to validate single tag
(define-private (is-tag-valid (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Helper function to validate tag list
(define-private (are-tags-valid (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter is-tag-valid tags)) (len tags))
  )
)

;; Helper function to calculate weight difference
(define-private (compute-weight-delta (weight-a uint) (weight-b uint))
  (let
    (
      (difference (if (> weight-a weight-b)
                     (- weight-a weight-b)
                     (- weight-b weight-a)))
      (threshold u50)
    )
    (< difference threshold)
  )
)

;; Helper function to validate label format
(define-private (is-label-valid (label (string-ascii 64)) (asset-id uint))
  (and
    (> (len label) u0)
    (< (len label) u65)
  )
)

;; Helper function to validate metadata format
(define-private (is-metadata-valid (metadata (string-ascii 128)))
  (and
    (> (len metadata) u0)
    (< (len metadata) u129)
  )
)

;; Public function to register new asset
(define-public (register-new-asset 
  (asset-label (string-ascii 64))
  (weight-factor uint)
  (metadata-string (string-ascii 128))
  (tag-list (list 10 (string-ascii 32)))
)
  (let
    (
      (new-asset-id (+ (var-get asset-id-sequence) u1))
    )
    (asserts! (is-label-valid asset-label new-asset-id) ERR_INVALID_INPUT)
    (asserts! (> weight-factor u0) ERR_LIMIT_EXCEEDED)
    (asserts! (< weight-factor u1000000000) ERR_LIMIT_EXCEEDED)
    (asserts! (is-metadata-valid metadata-string) ERR_INVALID_INPUT)
    (asserts! (are-tags-valid tag-list) ERR_FORMAT_INVALID)

    (map-insert asset-records
      { asset-id: new-asset-id }
      {
        asset-label: asset-label,
        owner-principal: tx-sender,
        weight-factor: weight-factor,
        created-at-block: block-height,
        metadata-string: metadata-string,
        tag-list: tag-list
      }
    )

    (map-insert owner-access-rights
      { asset-id: new-asset-id, owner-principal: tx-sender }
      { has-access: true }
    )

    (var-set asset-id-sequence new-asset-id)
    (ok new-asset-id)
  )
)


