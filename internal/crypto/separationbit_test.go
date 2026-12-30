package crypto_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"path/filepath"
	"testing"

	"github.com/emakeev/milenage"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/svinson1121/vectorcore-hss/internal/crypto"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	pgstore "github.com/svinson1121/vectorcore-hss/internal/repository/postgres"
)

// TS 33.501 §6.1.3.2.0 step 1: the separation bit of a 5G vector is 1 whatever
// AMF the AUC has, and MAC-A is calculated over that AMF.
func Test5GVectorSeparationBit(t *testing.T) {
	const kHex, opcHex = "465b5ce8b199b49faa5f0a2ee238a6bc", "cd63cb71954a9f4e48a5994e37a02baf"
	k, _ := hex.DecodeString(kHex)
	opc, _ := hex.DecodeString(opcHex)
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "t.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&models.AUC{}); err != nil {
		t.Fatal(err)
	}
	store := pgstore.New(db, 2)
	for stored, want := range map[string][]byte{
		"0000": {0x80, 0x00}, "8000": {0x80, 0x00}, "0001": {0x80, 0x01}, "b9b9": {0xb9, 0xb9},
	} {
		auc := &models.AUC{Ki: kHex, OPc: opcHex, AMF: stored, SQN: 320}
		if err := db.Create(auc).Error; err != nil {
			t.Fatal(err)
		}
		v, err := crypto.Generate5GAKAVector(auc, nil, "5G:mnc001.mcc001.3gppnetwork.org", store, context.Background())
		if err != nil {
			t.Fatal(err)
		}
		_, ak, err := milenage.F2F5(k, v.RAND, opc)
		if err != nil {
			t.Fatal(err)
		}
		sqn := make([]byte, 6)
		for i := range sqn {
			sqn[i] = v.AUTN[i] ^ ak[i]
		}
		macA, _, err := milenage.F1(k, sqn, v.RAND, opc, want)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(v.AUTN[6:8], want) || !bytes.Equal(v.AUTN[8:], macA) {
			t.Errorf("AMF %s: AUTN %x, want AMF %x and MAC-A %x", stored, v.AUTN, want, macA)
		}
		var row models.AUC
		if err := db.First(&row, auc.AUCID).Error; err != nil || row.AMF != stored || auc.AMF != stored {
			t.Errorf("stored AMF is now %s / %s, want %s (%v)", row.AMF, auc.AMF, stored, err)
		}
	}
	if _, err := crypto.Generate5GAKAVector(&models.AUC{Ki: kHex, OPc: opcHex, AMF: "80"}, nil, "5G:x", store, context.Background()); err == nil {
		t.Error("an AMF of one byte is accepted")
	}
}
