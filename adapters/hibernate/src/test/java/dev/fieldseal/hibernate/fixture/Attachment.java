package dev.fieldseal.hibernate.fixture;

import dev.fieldseal.core.IndexDeclaration.Idf;
import dev.fieldseal.core.IndexDeclaration.Normalizer;
import dev.fieldseal.hibernate.BlindIndex;
import dev.fieldseal.hibernate.Encrypted;
import dev.fieldseal.hibernate.FieldsealTable;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import java.util.UUID;

/**
 * An encrypted {@code byte[]} with a blind index on it, and a plain status: #465's shape, where
 * the application edits the array in place after an earlier update in the same session.
 */
@Entity
@FieldsealTable("018f3c2e-7a1b-7c3d-8e4f-0000000000e8")
public class Attachment {
    @Id
    public UUID id;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000e9")
    public byte[] data;

    @BlindIndex(source = "data", suiteId = 0xFF01, id = "exact", idf = Idf.HMAC_SHA512,
            normalize = Normalizer.IDENTITY, truncateBits = 15, projectedPopulation = 100_000)
    public byte[] dataIndex;

    public String status;

    public Attachment() {}

    public Attachment(byte[] data, String status) {
        this.id = UUID.randomUUID();
        this.data = data;
        this.status = status;
    }
}
