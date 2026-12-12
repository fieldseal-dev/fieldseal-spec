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
 * The {@code clear} job's scenarios (tools/backfill/PROCEDURE.md §14): {@code body} is
 * tenant-bound with a serving index and a building one, {@code memo} is tenant-bound with one
 * index, and {@code note} is not tenant-bound, for a clear of every row. The application writes
 * under {@code tenant}; {@code site}, {@code org} and {@code bin} are other tenant columns, a
 * text, an integer and a binary one, for the scope's parsing and §14.6's comparison. A clear
 * reads no envelope, so a run may name any of them.
 */
@Entity
@Table(name = "bf_cleared")
@FieldsealTable("018f3c2e-7a1b-7c3d-8e4f-000000000100")
public class Cleared {
    @Id
    public Long id;

    @Version
    public Long version;

    public String tenant;

    public String site;

    public Long org;

    public byte[] bin;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000000101", tenantBound = true)
    public String body;

    @BlindIndex(source = "body", id = "exact", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
            normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
            projectedPopulation = 100_000)
    public byte[] bodyIndex;

    @BlindIndex(source = "body", id = "exact-v2", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
            normalize = Normalizer.IDENTITY, truncateBits = 32,
            projectedPopulation = 10_000_000_000L, building = true)
    public byte[] bodyIndexV2;

    public String bodyLegacy;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000000102", tenantBound = true)
    public String memo;

    @BlindIndex(source = "memo", id = "exact", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
            normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
            projectedPopulation = 100_000)
    public byte[] memoIndex;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-000000000103")
    public String note;

    @BlindIndex(source = "note", id = "exact", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
            normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
            projectedPopulation = 100_000)
    public byte[] noteIndex;

    public Cleared() {}
}
