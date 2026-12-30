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

// The separation bit is 1 whatever AMF the AUC has, and MAC-A is calculated
// over that AMF: TS 33.501 §6.1.3.2.0 step 1 (5G), TS 33.401 §6.1.2 (E-UTRAN).
func TestSeparationBit(t *testing.T) {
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
	store, ctx := pgstore.New(db, 2), context.Background()
	// The constants of TS 35.206 as a custom profile.
	zeros := "0000000000000000000000000000000"
	custom := &models.AlgorithmProfile{
		C1: zeros + "0", C2: zeros + "1", C3: zeros + "2", C4: zeros + "4", C5: zeros + "8",
		R1: 64, R2: 0, R3: 32, R4: 64, R5: 96,
	}

	type challenge struct{ rand, autn []byte }
	generate := map[string]func(*models.AUC, *models.AlgorithmProfile) ([]challenge, error){
		"5G": func(auc *models.AUC, p *models.AlgorithmProfile) ([]challenge, error) {
			v, err := crypto.Generate5GAKAVector(auc, p, "5G:mnc001.mcc001.3gppnetwork.org", store, ctx)
			if err != nil {
				return nil, err
			}
			return []challenge{{v.RAND, v.AUTN}}, nil
		},
		"E-UTRAN": func(auc *models.AUC, p *models.AlgorithmProfile) ([]challenge, error) {
			vs, err := crypto.GenerateEUTRANVectors(auc, p, []byte{0x00, 0xf1, 0x10}, 2, store, ctx)
			var cs []challenge
			for _, v := range vs {
				cs = append(cs, challenge{v.RAND, v.AUTN})
			}
			return cs, err
		},
	}
	for kind, gen := range generate {
		for _, profile := range []*models.AlgorithmProfile{nil, custom} {
			for stored, want := range map[string][]byte{
				"0000": {0x80, 0x00}, "8000": {0x80, 0x00}, "0001": {0x80, 0x01}, "b9b9": {0xb9, 0xb9},
			} {
				auc := &models.AUC{Ki: kHex, OPc: opcHex, AMF: stored, SQN: 320}
				if err := db.Create(auc).Error; err != nil {
					t.Fatal(err)
				}
				cs, err := gen(auc, profile)
				if err != nil || len(cs) == 0 {
					t.Fatalf("%s: %d vectors, %v", kind, len(cs), err)
				}
				for _, c := range cs {
					_, ak, err := milenage.F2F5(k, c.rand, opc)
					if err != nil {
						t.Fatal(err)
					}
					sqn := make([]byte, 6)
					for i := range sqn {
						sqn[i] = c.autn[i] ^ ak[i]
					}
					macA, _, err := milenage.F1(k, sqn, c.rand, opc, want)
					if err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(c.autn[6:8], want) || !bytes.Equal(c.autn[8:], macA) {
						t.Errorf("%s, AMF %s: AUTN %x, want AMF %x and MAC-A %x", kind, stored, c.autn, want, macA)
					}
				}
				var row models.AUC
				if err := db.First(&row, auc.AUCID).Error; err != nil || row.AMF != stored || auc.AMF != stored {
					t.Errorf("%s: stored AMF is now %s / %s, want %s (%v)", kind, row.AMF, auc.AMF, stored, err)
				}
			}
		}
		if _, err := gen(&models.AUC{Ki: kHex, OPc: opcHex, AMF: "80"}, nil); err == nil {
			t.Errorf("%s: an AMF of one byte is accepted", kind)
		}
	}
}
