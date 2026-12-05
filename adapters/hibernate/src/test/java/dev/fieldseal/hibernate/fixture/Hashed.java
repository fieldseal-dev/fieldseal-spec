package dev.fieldseal.hibernate.fixture;

import dev.fieldseal.core.IndexDeclaration.Idf;
import dev.fieldseal.core.IndexDeclaration.Normalizer;
import dev.fieldseal.hibernate.BlindIndex;
import dev.fieldseal.hibernate.Encrypted;
import dev.fieldseal.hibernate.FieldsealTable;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/** An Argon2id-indexed column with a legacy column, and a plain label (BF-58). */
@Entity
@Table(name = "bf_hashed")
@FieldsealTable("018f3c2e-7a1b-7c3d-8e4f-0000000000f8")
public class Hashed {
    @Id
    public Long id;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000f9")
    public String email;

    @BlindIndex(source = "email", suiteId = 0xFF01, idf = Idf.ARGON2ID,
            normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
            projectedPopulation = 100_000)
    public byte[] emailIndex;

    public String emailLegacy;

    public String label;

    public Hashed() {}
}
