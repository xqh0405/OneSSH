// Package keygen 生成网关托管的 SSH 密钥对，供密钥页与主机轮换共用。
package keygen

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"

	"encoding/pem"
	"golang.org/x/crypto/ssh"
)

// Pair 是一对新生成的 ed25519 密钥：私钥为 OpenSSH 格式 PEM，公钥为 authorized_keys 单行。
type Pair struct {
	PrivatePEM []byte
	PublicKey  string
}

// Ed25519 生成 ed25519 密钥对。comment 会写进私钥块与公钥行尾，便于在目标机上辨认来源。
func Ed25519(comment string) (Pair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Pair{}, fmt.Errorf("生成 ed25519 密钥: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return Pair{}, fmt.Errorf("编码私钥: %w", err)
	}
	for i := range priv {
		priv[i] = 0
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return Pair{}, fmt.Errorf("编码公钥: %w", err)
	}
	return Pair{PrivatePEM: pem.EncodeToMemory(block), PublicKey: string(ssh.MarshalAuthorizedKey(sshPub))}, nil
}
