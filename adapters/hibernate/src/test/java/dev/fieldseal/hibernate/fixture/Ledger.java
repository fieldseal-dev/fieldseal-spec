package dev.fieldseal.hibernate.fixture;

import dev.fieldseal.core.IndexDeclaration.Idf;
import dev.fieldseal.core.IndexDeclaration.Normalizer;
import dev.fieldseal.hibernate.BlindIndex;
import dev.fieldseal.hibernate.Encrypted;
import dev.fieldseal.hibernate.FieldsealTable;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;

/**
 * The backfill's workhorse (docs/29 §11.7): a numeric key, a numeric {@code @Version}, an indexed
 * email and an age with legacy columns, and a note and a blob encrypted in place. The age's legacy
 * column is text, mapped two ways: {@code ageLegacy} as a {@code String}, the supported path, whose
 * text the target's strict conversion reads (BF-60, docs/29 §11.6); and {@code ageMistyped} as an
 * {@code Integer} over the same kind of column, BF-68's shape, every value of which is refused
 * (#454).
 */
@Entity
@Table(name = "bf_ledger")
@FieldsealTable("018f3c2e-7a1b-7c3d-8e4f-0000000000d0")
public class Ledger {
    @Id
    public Long id;

    @Version
    public Long version;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000d1")
    public String email;

    @BlindIndex(source = "email", suiteId = 0xFF01, id = "exact", idf = Idf.HMAC_SHA512,
            normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
            projectedPopulation = 100_000)
    public byte[] emailIndex;

    public String emailLegacy;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000d2")
    public Integer age;

    @Column(columnDefinition = "varchar(32)")
    public String ageLegacy;

    @Column(columnDefinition = "varchar(32)")
    public Integer ageMistyped;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000d3")
    public String note;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000d4")
    public byte[] blob;

    public String status;

    public Ledger() {}
}
