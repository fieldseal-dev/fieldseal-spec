package dev.fieldseal.hibernate.fixture;

import dev.fieldseal.core.IndexDeclaration.Idf;
import dev.fieldseal.core.IndexDeclaration.Normalizer;
import dev.fieldseal.hibernate.BlindIndex;
import dev.fieldseal.hibernate.Encrypted;
import dev.fieldseal.hibernate.FieldsealTable;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.Id;
import jakarta.persistence.ManyToOne;

/**
 * {@link Member} beside an indexed attribute that is not tenant-bound, and with an association
 * loaded with it (#556).
 */
@Entity
@FieldsealTable("018f3c2e-7a1b-7c3d-8e4f-000000556021")
public class Pal {
    @Id
    public String id;

    public String tenantId;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000556022", tenantBound = true)
    public String email;

    @BlindIndex(source = "email", suiteId = 0xFF01, idf = Idf.HMAC_SHA512, normalize = Normalizer.NFC_CASEFOLD_V1,
            truncateBits = 15, projectedPopulation = 100_000)
    public byte[] emailIndex;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000556023")
    public String nickname;

    @BlindIndex(source = "nickname", suiteId = 0xFF01, idf = Idf.HMAC_SHA512, normalize = Normalizer.NFC_CASEFOLD_V1,
            truncateBits = 15, projectedPopulation = 100_000)
    public byte[] nicknameIndex;

    @ManyToOne(fetch = FetchType.EAGER)
    public Pal friend;

    public Pal() {}

    public Pal(String id, String tenantId, String email, String nickname) {
        this.id = id;
        this.tenantId = tenantId;
        this.email = email;
        this.nickname = nickname;
    }
}
