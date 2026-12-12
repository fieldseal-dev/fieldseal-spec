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
 * The {@code reindex} job's scenarios (tools/backfill/PROCEDURE.md §13): {@code email} has its
 * serving index and a building one under a new id and another normalizer; {@code code} is
 * tenant-bound and has only a building index, which refuses a value it cannot index. Legacy
 * columns let an {@code encrypt} run fill the table first. {@link ReindexedSwitched} maps the
 * same table after the switch. The building indexes are 32 bits wide, so that BF-16 can look for
 * each derived index value in the output: a 2-byte value would match any long text by chance.
 */
@Entity
@Table(name = "bf_reindexed")
@FieldsealTable("018f3c2e-7a1b-7c3d-8e4f-0000000000c8")
public class Reindexed {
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
            projectedPopulation = 100_000)
    public byte[] emailIndex;

    @BlindIndex(source = "email", id = "exact-v2", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
            normalize = Normalizer.IDENTITY, truncateBits = 32,
            projectedPopulation = 10_000_000_000L, building = true)
    public byte[] emailIndexV2;

    public String emailLegacy;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000ca", tenantBound = true)
    public String code;

    @BlindIndex(source = "code", id = "exact", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
            normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 32,
            projectedPopulation = 10_000_000_000L, building = true)
    public byte[] codeIndex;

    public String codeLegacy;

    public String status;

    public Reindexed() {}
}
