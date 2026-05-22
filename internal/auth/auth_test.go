package auth

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestPasswordHashing(t *testing.T) {
	password := "supersecret"

	hash, err := HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}

	match, err := CheckPasswordHash(password, hash)
	if err != nil {
		t.Fatal(err)
	}

	if !match {
		t.Fatal("passwords should match")
	}
}

func TestJWT(t *testing.T) {
	userID := uuid.New()

	tokenSecret := "mysecret"

	token, err := MakeJWT(
		userID,
		tokenSecret,
		time.Hour,
	)

	if err != nil {
		t.Fatal(err)
	}

	validatedID, err := ValidateJWT(token, tokenSecret)
	if err != nil {
		t.Fatal(err)
	}

	if validatedID != userID {
		t.Fatal("user IDs should match")
	}
}

func TestExpiredJWT(t *testing.T) {
	userID := uuid.New()

	token, err := MakeJWT(
		userID,
		"secret",
		-time.Hour,
	)

	if err != nil {
		t.Fatal(err)
	}

	_, err = ValidateJWT(token, "secret")

	if err == nil {
		t.Fatal("expected expired token error")
	}
}

func TestWrongSecretJWT(t *testing.T) {
	userID := uuid.New()

	token, err := MakeJWT(
		userID,
		"correct-secret",
		time.Hour,
	)

	if err != nil {
		t.Fatal(err)
	}

	_, err = ValidateJWT(token, "wrong-secret")

	if err == nil {
		t.Fatal("expected invalid signature error")
	}
}
