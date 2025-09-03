(define-constant contract-owner tx-sender)

(define-constant err-owner-only (err u100))
(define-constant err-not-whitelisted (err u101))
(define-constant err-already-whitelisted (err u102))
(define-constant err-not-found (err u103))
(define-constant err-unauthorized (err u104))
(define-constant err-invalid-principal (err u105))
(define-constant err-self-removal (err u106))
(define-constant err-access-expired (err u107))

(define-data-var contract-active bool true)
(define-data-var total-whitelisted uint u0)
(define-data-var total-deposits uint u0)

(define-map whitelist principal bool)
(define-map user-deposits principal uint)
(define-map access-permissions principal (list 10 (string-ascii 50)))
(define-map user-activity principal uint)
(define-map access-expiry principal uint)

(define-private (is-owner)
    (is-eq tx-sender contract-owner))

(define-private (is-access-expired (user principal))
    (let ((expiry (default-to u0 (map-get? access-expiry user))))
        (and (> expiry u0) (<= expiry stacks-block-height))))

(define-read-only (is-whitelisted (user principal))
    (and 
        (default-to false (map-get? whitelist user))
        (not (is-access-expired user))))

(define-read-only (get-contract-owner)
    contract-owner)

(define-read-only (is-contract-active)
    (var-get contract-active))

(define-read-only (get-total-whitelisted)
    (var-get total-whitelisted))

(define-read-only (get-total-deposits)
    (var-get total-deposits))

(define-read-only (get-user-deposit (user principal))
    (default-to u0 (map-get? user-deposits user)))

(define-read-only (get-user-permissions (user principal))
    (default-to (list) (map-get? access-permissions user)))

(define-read-only (get-user-activity (user principal))
    (default-to u0 (map-get? user-activity user)))

(define-read-only (get-user-expiry (user principal))
    (default-to u0 (map-get? access-expiry user)))

(define-read-only (is-access-active (user principal))
    (and (is-whitelisted user) (not (is-access-expired user))))

(define-public (add-to-whitelist (user principal))
    (begin
        (asserts! (is-owner) err-owner-only)
        (asserts! (var-get contract-active) err-unauthorized)
        (asserts! (not (is-whitelisted user)) err-already-whitelisted)
        (map-set whitelist user true)
        (var-set total-whitelisted (+ (var-get total-whitelisted) u1))
        (print {event: "user-whitelisted", user: user, timestamp: stacks-block-height})
        (ok true)))

(define-public (remove-from-whitelist (user principal))
    (begin
        (asserts! (is-owner) err-owner-only)
        (asserts! (var-get contract-active) err-unauthorized)
        (asserts! (is-whitelisted user) err-not-found)
        (asserts! (not (is-eq user contract-owner)) err-self-removal)
        (map-delete whitelist user)
        (map-delete access-permissions user)
        (map-delete access-expiry user)
        (var-set total-whitelisted (- (var-get total-whitelisted) u1))
        (print {event: "user-removed", user: user, timestamp: stacks-block-height})
        (ok true)))

(define-public (bulk-add-whitelist (users (list 20 principal)))
    (begin
        (asserts! (is-owner) err-owner-only)
        (asserts! (var-get contract-active) err-unauthorized)
        (ok (map add-single-user users))))

(define-private (add-single-user (user principal))
    (begin
        (if (not (is-whitelisted user))
            (begin
                (map-set whitelist user true)
                (var-set total-whitelisted (+ (var-get total-whitelisted) u1))
                true)
            false)))

(define-public (deposit-funds)
    (let ((current-deposit (get-user-deposit tx-sender))
          (deposit-amount u1000))
        (asserts! (var-get contract-active) err-unauthorized)
        (asserts! (is-whitelisted tx-sender) err-not-whitelisted)
        (map-set user-deposits tx-sender (+ current-deposit deposit-amount))
        (var-set total-deposits (+ (var-get total-deposits) deposit-amount))
        (increment-user-activity tx-sender)
        (print {event: "funds-deposited", user: tx-sender, amount: deposit-amount, total: (+ current-deposit deposit-amount)})
        (ok deposit-amount)))

(define-public (withdraw-funds (amount uint))
    (let ((current-deposit (get-user-deposit tx-sender)))
        (asserts! (var-get contract-active) err-unauthorized)
        (asserts! (is-whitelisted tx-sender) err-not-whitelisted)
        (asserts! (>= current-deposit amount) err-unauthorized)
        (map-set user-deposits tx-sender (- current-deposit amount))
        (var-set total-deposits (- (var-get total-deposits) amount))
        (increment-user-activity tx-sender)
        (print {event: "funds-withdrawn", user: tx-sender, amount: amount, remaining: (- current-deposit amount)})
        (ok amount)))

(define-public (set-user-permissions (user principal) (permissions (list 10 (string-ascii 50))))
    (begin
        (asserts! (is-owner) err-owner-only)
        (asserts! (var-get contract-active) err-unauthorized)
        (asserts! (is-whitelisted user) err-not-whitelisted)
        (map-set access-permissions user permissions)
        (print {event: "permissions-updated", user: user, permissions: permissions})
        (ok true)))

(define-public (execute-protected-action (action (string-ascii 50)))
    (begin
        (asserts! (var-get contract-active) err-unauthorized)
        (asserts! (is-whitelisted tx-sender) err-not-whitelisted)
        (increment-user-activity tx-sender)
        (print {event: "protected-action-executed", user: tx-sender, action: action, timestamp: stacks-block-height})
        (ok action)))

(define-public (transfer-ownership (new-owner principal))
    (begin
        (asserts! (is-owner) err-owner-only)
        (asserts! (var-get contract-active) err-unauthorized)
        (asserts! (is-whitelisted new-owner) err-not-whitelisted)
        (map-set whitelist new-owner true)
        (print {event: "ownership-transferred", old-owner: contract-owner, new-owner: new-owner})
        (ok new-owner)))

(define-public (toggle-contract-status)
    (begin
        (asserts! (is-owner) err-owner-only)
        (let ((current-status (var-get contract-active)))
            (var-set contract-active (not current-status))
            (print {event: "contract-status-changed", active: (not current-status), timestamp: stacks-block-height})
            (ok (not current-status)))))

(define-public (emergency-pause)
    (begin
        (asserts! (is-owner) err-owner-only)
        (var-set contract-active false)
        (print {event: "emergency-pause-activated", timestamp: stacks-block-height})
        (ok true)))

(define-public (batch-remove-users (users (list 10 principal)))
    (begin
        (asserts! (is-owner) err-owner-only)
        (asserts! (var-get contract-active) err-unauthorized)
        (ok (map remove-single-user users))))

(define-private (remove-single-user (user principal))
    (begin
        (if (and (is-whitelisted user) (not (is-eq user contract-owner)))
            (begin
                (map-delete whitelist user)
                (map-delete access-permissions user)
                (map-delete access-expiry user)
                (var-set total-whitelisted (- (var-get total-whitelisted) u1))
                true)
            false)))

(define-private (increment-user-activity (user principal))
    (let ((current-activity (get-user-activity user)))
        (map-set user-activity user (+ current-activity u1))))

(define-public (get-contract-stats)
    (ok {
        owner: contract-owner,
        active: (var-get contract-active),
        total-whitelisted: (var-get total-whitelisted),
        total-deposits: (var-get total-deposits),
        stacks-block-height: stacks-block-height
    }))

(define-public (validate-access (required-permission (string-ascii 50)))
    (let ((user-perms (get-user-permissions tx-sender)))
        (asserts! (var-get contract-active) err-unauthorized)
        (asserts! (is-whitelisted tx-sender) err-not-whitelisted)
        (asserts! (is-some (index-of user-perms required-permission)) err-unauthorized)
        (increment-user-activity tx-sender)
        (print {event: "access-validated", user: tx-sender, permission: required-permission})
        (ok true)))

(define-public (whitelist-self)
    (begin
        (asserts! (is-owner) err-owner-only)
        (asserts! (var-get contract-active) err-unauthorized)
        (map-set whitelist tx-sender true)
        (var-set total-whitelisted (+ (var-get total-whitelisted) u1))
        (print {event: "owner-self-whitelisted", owner: tx-sender})
        (ok true)))

(define-public (grant-temporary-access (user principal) (duration-blocks uint))
    (begin
        (asserts! (is-owner) err-owner-only)
        (asserts! (var-get contract-active) err-unauthorized)
        (asserts! (> duration-blocks u0) err-unauthorized)
        (let ((expiry-block (+ stacks-block-height duration-blocks)))
            (if (not (is-whitelisted user))
                (var-set total-whitelisted (+ (var-get total-whitelisted) u1))
                true)
            (map-set whitelist user true)
            (map-set access-expiry user expiry-block)
            (print {event: "temporary-access-granted", user: user, expires-at: expiry-block, duration: duration-blocks})
            (ok expiry-block))))

(define-public (extend-access (user principal) (additional-blocks uint))
    (begin
        (asserts! (is-owner) err-owner-only)
        (asserts! (var-get contract-active) err-unauthorized)
        (asserts! (is-whitelisted user) err-not-whitelisted)
        (asserts! (> additional-blocks u0) err-unauthorized)
        (let ((current-expiry (get-user-expiry user))
              (new-expiry (if (> current-expiry u0)
                            (+ current-expiry additional-blocks)
                            (+ stacks-block-height additional-blocks))))
            (map-set access-expiry user new-expiry)
            (print {event: "access-extended", user: user, new-expiry: new-expiry, extension: additional-blocks})
            (ok new-expiry))))

(define-public (grant-permanent-access (user principal))
    (begin
        (asserts! (is-owner) err-owner-only)
        (asserts! (var-get contract-active) err-unauthorized)
        (if (not (is-whitelisted user))
            (var-set total-whitelisted (+ (var-get total-whitelisted) u1))
            true)
        (map-set whitelist user true)
        (map-delete access-expiry user)
        (print {event: "permanent-access-granted", user: user})
        (ok true)))

(define-public (revoke-expired-access (user principal))
    (begin
        (asserts! (var-get contract-active) err-unauthorized)
        (asserts! (is-access-expired user) err-unauthorized)
        (map-delete whitelist user)
        (map-delete access-permissions user)
        (map-delete access-expiry user)
        (var-set total-whitelisted (- (var-get total-whitelisted) u1))
        (print {event: "expired-access-revoked", user: user, timestamp: stacks-block-height})
        (ok true)))

(define-public (bulk-revoke-expired)
    (begin
        (asserts! (is-owner) err-owner-only)
        (asserts! (var-get contract-active) err-unauthorized)
        (print {event: "bulk-expired-cleanup-initiated", timestamp: stacks-block-height})
        (ok true)))

(define-read-only (get-access-details (user principal))
    (ok {
        whitelisted: (default-to false (map-get? whitelist user)),
        expires-at: (get-user-expiry user),
        is-expired: (is-access-expired user),
        is-active: (is-whitelisted user),
        current-block: stacks-block-height
    }))

(define-read-only (get-remaining-blocks (user principal))
    (let ((expiry (get-user-expiry user)))
        (if (and (> expiry u0) (> expiry stacks-block-height))
            (ok (- expiry stacks-block-height))
            (ok u0))))

(map-set whitelist contract-owner true)
(var-set total-whitelisted u1)
