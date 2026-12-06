package dev.fieldseal.hibernate.fixture;

import dev.fieldseal.core.IndexDeclaration.Idf;
import dev.fieldseal.core.IndexDeclaration.Normalizer;
import dev.fieldseal.hibernate.BlindIndex;
import dev.fieldseal.hibernate.Encrypted;
import dev.fieldseal.hibernate.FieldsealTable;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/**
 * The backfill's tenant scenarios (PROCEDURE.md §5.5): {@code plain}, not tenant-bound, and
 * {@code secret}, tenant-bound and indexed, each with a legacy column, and two tenant columns.
 */
@Entity
@Table(name = "bf_tenanted")
@FieldsealTable("018f3c2e-7a1b-7c3d-8e4f-0000000000e0")
public class Tenanted {
    @Id
    public Long id;

    public String tenant;

    public String region;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000e1")
    public String plain;

    public String plainLegacy;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000e2", tenantBound = true)
    public String secret;

    @BlindIndex(source = "secret", suiteId = 0xFF01, id = "exact", idf = Idf.HMAC_SHA512,
            normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
            projectedPopulation = 100_000)
    public byte[] secretIndex;

    public String secretLegacy;

    public Tenanted() {}
}
