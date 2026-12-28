package dev.fieldseal.hibernate.fixture;

import dev.fieldseal.core.IndexDeclaration.Idf;
import dev.fieldseal.core.IndexDeclaration.Normalizer;
import dev.fieldseal.hibernate.BlindIndex;
import dev.fieldseal.hibernate.Encrypted;
import dev.fieldseal.hibernate.FieldsealTable;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import java.util.UUID;
import org.hibernate.annotations.TenantId;

/** {@link Member} with its tenant mapped as {@code @TenantId}, which Hibernate filters on (#556). */
@Entity
@FieldsealTable("018f3c2e-7a1b-7c3d-8e4f-000000556011")
public class ScopedMember {
    @Id
    public UUID id;

    @TenantId
    public String tenantId;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000556012", tenantBound = true)
    public String email;

    @BlindIndex(source = "email", suiteId = 0xFF01, idf = Idf.HMAC_SHA512, normalize = Normalizer.NFC_CASEFOLD_V1,
            truncateBits = 15, projectedPopulation = 100_000)
    public byte[] emailIndex;

    public ScopedMember() {}

    public ScopedMember(String tenantId, String email) {
        this.id = UUID.randomUUID();
        this.tenantId = tenantId;
        this.email = email;
    }
}
