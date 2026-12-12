package dev.fieldseal.hibernate.fixture;

import dev.fieldseal.core.IndexDeclaration.Idf;
import dev.fieldseal.core.IndexDeclaration.Normalizer;
import dev.fieldseal.hibernate.BlindIndex;
import dev.fieldseal.hibernate.Encrypted;
import dev.fieldseal.hibernate.FieldsealTable;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;

/**
 * {@link Reindexed} after the switch (PROCEDURE §13.4): {@code emailIndexV2} and {@code
 * codeIndex} serve lookups and {@code emailIndex} is marked building. Same table, columns, ids
 * and declarations; only the roles moved. Mapped by its own session factory over the same
 * database.
 */
@Entity(name = "ReindexedSwitched")
@Table(name = "bf_reindexed")
@FieldsealTable("018f3c2e-7a1b-7c3d-8e4f-0000000000c8")
public class ReindexedSwitched {
    @Id
    public Long id;

    @Version
    public Long version;

    public String tenant;

    public String region;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000c9")
    public String email;

    @BlindIndex(source = "email", id = "exact", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
            normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
            projectedPopulation = 100_000, building = true)
    public byte[] emailIndex;

    @BlindIndex(source = "email", id = "exact-v2", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
            normalize = Normalizer.IDENTITY, truncateBits = 32,
            projectedPopulation = 10_000_000_000L)
    public byte[] emailIndexV2;

    public String emailLegacy;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000ca", tenantBound = true)
    public String code;

    @BlindIndex(source = "code", id = "exact", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
            normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 32,
            projectedPopulation = 10_000_000_000L)
    public byte[] codeIndex;

    public String codeLegacy;

    public String status;

    public ReindexedSwitched() {}
}
