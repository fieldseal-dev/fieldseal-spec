package dev.fieldseal.hibernate.fixture;

import dev.fieldseal.core.IndexDeclaration.Idf;
import dev.fieldseal.core.IndexDeclaration.Normalizer;
import dev.fieldseal.hibernate.BlindIndex;
import dev.fieldseal.hibernate.Encrypted;
import dev.fieldseal.hibernate.FieldsealTable;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import java.util.UUID;

/** A tenant-bound, indexed attribute beside the application's own plaintext tenant (#556). */
@Entity
@FieldsealTable("018f3c2e-7a1b-7c3d-8e4f-000000556001")
public class Member {
    @Id
    public UUID id;

    public String tenantId;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000556002", tenantBound = true)
    public String email;

    @BlindIndex(source = "email", suiteId = 0xFF01, idf = Idf.HMAC_SHA512, normalize = Normalizer.NFC_CASEFOLD_V1,
            truncateBits = 15, projectedPopulation = 100_000)
    public byte[] emailIndex;

    public Member() {}

    public Member(String tenantId, String email) {
        this.id = UUID.randomUUID();
        this.tenantId = tenantId;
        this.email = email;
    }
}
