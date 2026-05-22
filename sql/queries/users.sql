-- name: CreateUser :one
INSERT INTO users (
    id,
    created_at,
    updated_at,
    email,
    hashed_password,
    is_chirpy_red
)
VALUES (
    $1,
    $2,
    $3,
    $4,
    $5,
    FALSE
)
RETURNING *;


-- name: GetUserByEmail :one
SELECT *
FROM users
WHERE email = $1;


-- name: DeleteAllUsers :exec
DELETE FROM users;


-- name: UpgradeUserToChirpyRed :exec
UPDATE users
SET is_chirpy_red = TRUE
WHERE id = $1;