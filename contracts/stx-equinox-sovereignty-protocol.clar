;; equinox-sovereignty-voke

;; ERROR DEFINITIONS
(define-constant ERR_RECORD_NOT_FOUND (err u401))
(define-constant ERR_RECORD_ALREADY_EXISTS (err u402))
(define-constant ERR_INVALID_NAME (err u403))
(define-constant ERR_INVALID_PARAMETERS (err u404))
(define-constant ERR_UNAUTHORIZED_ACCESS (err u405))
(define-constant ERR_INVALID_ZONE (err u406))
(define-constant ERR_OPERATION_BLOCKED (err u407))
(define-constant ERR_ACCESS_DENIED (err u408))
(define-constant ERR_INVALID_CREDENTIAL (err u409))
(define-constant ERR_INVALID_PRINCIPAL (err u410))
(define-constant ERR_ALREADY_TRACKING (err u411))
(define-constant ERR_NOT_TRACKING (err u412))

;; PROTOCOL ADMINISTRATOR
(define-constant SYSTEM_ADMINISTRATOR tx-sender)

;; SEQUENCE TRACKERS
(define-data-var record-counter uint u0)

;; PRIMARY DATA STRUCTURES
(define-map orbital-records
  { record-id: uint }
  {
    record-name: (string-ascii 64),
    controller-principal: principal,
    weight-units: uint,
    genesis-block: uint,
    zone-identifier: (string-ascii 32),
    info-string: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)

(define-map tracking-sessions
  { tracker-principal: principal, record-id: uint }
  {
    session-start: uint,
    session-modified: uint
  }
)

(define-map authorization-ledger
  { record-id: uint, authorized-principal: principal }
  { 
    authorization-status: bool,
    authorizer-principal: principal,
    authorization-block: uint
  }
)

;; VALIDATION HELPER FUNCTIONS
(define-private (verify-principal-valid (target-principal principal))
  (not (is-eq target-principal 'ST000000000000000000002AMW42H))
)

(define-private (verify-record-present (target-record uint))
  (is-some (map-get? orbital-records { record-id: target-record }))
)

(define-private (verify-controller-match (target-record uint) (target-principal principal))
  (match (map-get? orbital-records { record-id: target-record })
    record-details (is-eq (get controller-principal record-details) target-principal)
    false
  )
)

(define-private (verify-authorized-access (target-record uint) (target-principal principal))
  (match (map-get? authorization-ledger { record-id: target-record, authorized-principal: target-principal })
    auth-details (get authorization-status auth-details)
    false
  )
)

(define-private (verify-tracking-exists (target-record uint) (tracker-principal principal))
  (is-some (map-get? tracking-sessions { tracker-principal: tracker-principal, record-id: target-record }))
)

;; TAG VALIDATION UTILITIES
(define-private (validate-single-tag (input-tag (string-ascii 32)))
  (and 
    (> (len input-tag) u0)
    (< (len input-tag) u33)
  )
)

(define-private (validate-tag-collection (input-tags (list 10 (string-ascii 32))))
  (and
    (> (len input-tags) u0)
    (<= (len input-tags) u10)
    (is-eq (len (filter validate-single-tag input-tags)) (len input-tags))
  )
)

;; PRIMARY WRITE OPERATIONS
(define-public (register-orbital-record (name-input (string-ascii 64)) (weight-input uint) (zone-input (string-ascii 32)) 
                                        (info-input (string-ascii 128)) (tags-input (list 10 (string-ascii 32))))
  (let
    (
      (new-record-id (+ (var-get record-counter) u1))
    )
    (asserts! (> (len name-input) u0) ERR_INVALID_NAME)
    (asserts! (< (len name-input) u65) ERR_INVALID_NAME)
    (asserts! (> weight-input u0) ERR_INVALID_PARAMETERS)
    (asserts! (< weight-input u1000000000) ERR_INVALID_PARAMETERS)
    (asserts! (> (len zone-input) u0) ERR_INVALID_ZONE)
    (asserts! (< (len zone-input) u33) ERR_INVALID_ZONE)
    (asserts! (> (len info-input) u0) ERR_INVALID_NAME)
    (asserts! (< (len info-input) u129) ERR_INVALID_NAME)
    (asserts! (validate-tag-collection tags-input) ERR_INVALID_NAME)

    (map-insert orbital-records
      { record-id: new-record-id }
      {
        record-name: name-input,
        controller-principal: tx-sender,
        weight-units: weight-input,
        genesis-block: block-height,
        zone-identifier: zone-input,
        info-string: info-input,
        tag-collection: tags-input
      }
    )

    (map-insert authorization-ledger
      { record-id: new-record-id, authorized-principal: tx-sender }
      { 
        authorization-status: true,
        authorizer-principal: tx-sender,
        authorization-block: block-height
      }
    )
    (var-set record-counter new-record-id)
    (ok new-record-id)
  )
)

(define-public (modify-record-details (target-record uint) (updated-name (string-ascii 64)) (updated-weight uint) 
                                      (updated-zone (string-ascii 32)) (updated-info (string-ascii 128)) 
                                      (updated-tags (list 10 (string-ascii 32))))
  (let
    (
      (existing-record (unwrap! (map-get? orbital-records { record-id: target-record }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (verify-record-present target-record) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get controller-principal existing-record) tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len updated-name) u0) ERR_INVALID_NAME)
    (asserts! (< (len updated-name) u65) ERR_INVALID_NAME)
    (asserts! (> updated-weight u0) ERR_INVALID_PARAMETERS)
    (asserts! (< updated-weight u1000000000) ERR_INVALID_PARAMETERS)
    (asserts! (> (len updated-zone) u0) ERR_INVALID_ZONE)
    (asserts! (< (len updated-zone) u33) ERR_INVALID_ZONE)
    (asserts! (> (len updated-info) u0) ERR_INVALID_NAME)
    (asserts! (< (len updated-info) u129) ERR_INVALID_NAME)
    (asserts! (validate-tag-collection updated-tags) ERR_INVALID_NAME)

    (map-set orbital-records
      { record-id: target-record }
      (merge existing-record { 
        record-name: updated-name, 
        weight-units: updated-weight, 
        zone-identifier: updated-zone, 
        info-string: updated-info, 
        tag-collection: updated-tags 
      })
    )
    (ok true)
  )
)

(define-public (transfer-controller-rights (target-record uint) (new-controller principal))
  (let
    (
      (existing-record (unwrap! (map-get? orbital-records { record-id: target-record }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (verify-record-present target-record) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-controller-match target-record tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (not (is-eq new-controller tx-sender)) ERR_INVALID_CREDENTIAL)
    (asserts! (verify-principal-valid new-controller) ERR_INVALID_PRINCIPAL)

    (map-set orbital-records
      { record-id: target-record }
      (merge existing-record { controller-principal: new-controller })
    )

    (map-set authorization-ledger
      { record-id: target-record, authorized-principal: new-controller }
      {
        authorization-status: true,
        authorizer-principal: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-authorization (target-record uint) (revoked-principal principal))
  (let
    (
      (existing-record (unwrap! (map-get? orbital-records { record-id: target-record }) ERR_RECORD_NOT_FOUND))
      (existing-auth (unwrap! (map-get? authorization-ledger { record-id: target-record, authorized-principal: revoked-principal }) ERR_UNAUTHORIZED_ACCESS))
    )
    (asserts! (verify-record-present target-record) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-controller-match target-record tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (not (is-eq revoked-principal tx-sender)) ERR_INVALID_CREDENTIAL)

    (map-delete authorization-ledger { record-id: target-record, authorized-principal: revoked-principal })
    (if (verify-tracking-exists target-record revoked-principal)
      (map-delete tracking-sessions { tracker-principal: revoked-principal, record-id: target-record })
      true
    )
    (ok true)
  )
)

;; VERIFICATION OPERATIONS
(define-public (validate-record-consistency (target-record uint))
  (let
    (
      (existing-record (unwrap! (map-get? orbital-records { record-id: target-record }) ERR_RECORD_NOT_FOUND))
      (controller-auth (map-get? authorization-ledger { record-id: target-record, authorized-principal: (get controller-principal existing-record) }))
    )
    (asserts! (verify-record-present target-record) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-controller-match target-record tx-sender) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (is-some controller-auth) ERR_ACCESS_DENIED)
    (asserts! (and (> (len (get record-name existing-record)) u0) (< (len (get record-name existing-record)) u65)) ERR_INVALID_NAME)
    (asserts! (and (> (get weight-units existing-record) u0) (< (get weight-units existing-record) u1000000000)) ERR_INVALID_PARAMETERS)
    (asserts! (and (> (len (get zone-identifier existing-record)) u0) (< (len (get zone-identifier existing-record)) u33)) ERR_INVALID_ZONE)
    (asserts! (and (> (len (get info-string existing-record)) u0) (< (len (get info-string existing-record)) u129)) ERR_INVALID_NAME)
    (asserts! (validate-tag-collection (get tag-collection existing-record)) ERR_INVALID_NAME)

    (ok true)
  )
)

;; ADVANCED PROTOCOL OPERATIONS
(define-public (execute-credential-validation (target-record uint) (credential-code uint) (operation-label (string-ascii 32)))
  (let
    (
      (existing-record (unwrap! (map-get? orbital-records { record-id: target-record }) ERR_RECORD_NOT_FOUND))
      (existing-auth (unwrap! (map-get? authorization-ledger { record-id: target-record, authorized-principal: tx-sender }) ERR_ACCESS_DENIED))
      (validation-hash (+ target-record block-height (get weight-units existing-record)))
    )
    (asserts! (verify-record-present target-record) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-authorized-access target-record tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len operation-label) u0) ERR_INVALID_NAME)
    (asserts! (< (len operation-label) u33) ERR_INVALID_NAME)
    (asserts! (> credential-code u0) ERR_INVALID_CREDENTIAL)

    (asserts! (is-eq (mod validation-hash u1000) (mod credential-code u1000)) ERR_INVALID_CREDENTIAL)

    (map-set authorization-ledger
      { record-id: target-record, authorized-principal: tx-sender }
      (merge existing-auth { authorization-block: block-height })
    )

    (ok validation-hash)
  )
)

(define-public (log-action-event (target-record uint) (event-category (string-ascii 32)) (event-description (string-ascii 96)))
  (let
    (
      (existing-record (unwrap! (map-get? orbital-records { record-id: target-record }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (verify-record-present target-record) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-authorized-access target-record tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len event-category) u0) ERR_INVALID_NAME)
    (asserts! (< (len event-category) u33) ERR_INVALID_NAME)
    (asserts! (> (len event-description) u0) ERR_INVALID_NAME)
    (asserts! (< (len event-description) u97) ERR_INVALID_NAME)

    (map-set authorization-ledger
      { record-id: target-record, authorized-principal: tx-sender }
      { 
        authorization-status: true,
        authorizer-principal: tx-sender,
        authorization-block: block-height
      }
    )

    (ok block-height)
  )
)

;; CRITICAL OVERRIDE FUNCTIONALITY
(define-public (execute-administrator-override (target-record uint) (replacement-controller principal) (override-reason (string-ascii 64)))
  (let
    (
      (existing-record (unwrap! (map-get? orbital-records { record-id: target-record }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender SYSTEM_ADMINISTRATOR) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (verify-record-present target-record) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-principal-valid replacement-controller) ERR_INVALID_PRINCIPAL)
    (asserts! (> (len override-reason) u0) ERR_INVALID_NAME)
    (asserts! (< (len override-reason) u65) ERR_INVALID_NAME)
    (asserts! (not (is-eq replacement-controller (get controller-principal existing-record))) ERR_INVALID_CREDENTIAL)

    (map-set orbital-records
      { record-id: target-record }
      (merge existing-record { controller-principal: replacement-controller })
    )

    (map-set authorization-ledger
      { record-id: target-record, authorized-principal: replacement-controller }
      {
        authorization-status: true,
        authorizer-principal: SYSTEM_ADMINISTRATOR,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

