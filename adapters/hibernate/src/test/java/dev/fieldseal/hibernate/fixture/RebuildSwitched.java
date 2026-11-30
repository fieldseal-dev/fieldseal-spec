package dev.fieldseal.hibernate.fixture;

import dev.fieldseal.core.IndexDeclaration.Idf;
import dev.fieldseal.core.IndexDeclaration.Normalizer;
import dev.fieldseal.hibernate.BlindIndex;
import dev.fieldseal.hibernate.Encrypted;
import dev.fieldseal.hibernate.FieldsealTable;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.util.UUID;

/**
 * {@link Rebuild}'s table after the switch (docs/29 §2.3): {@code emailIndexV2} serves and
 * {@code emailIndex} is marked building. Same table, columns, ids and declarations; only the
 * roles moved. Mapped by its own session factory over the same database.
 */
@Entity(name = "RebuildSwitched")
@Table(name = "fs_rebuild")
@FieldsealTable("018f3c2e-7a1b-7c3d-8e4f-0000000000b1")
public class RebuildSwitched {
    @Id
    public UUID id;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000b2")
    public String email;

    @BlindIndex(source = "email", id = "exact", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
            normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
            projectedPopulation = 100_000, building = true)
    public byte[] emailIndex;

    @BlindIndex(source = "email", id = "exact-v2", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
            normalize = Normalizer.IDENTITY, truncateBits = 15, projectedPopulation = 100_000)
    public byte[] emailIndexV2;

    @Encrypted(column = "018f3c2e-7a1b-7c3d-8e4f-0000000000b3")
    public String code;

    @BlindIndex(source = "code", id = "exact", suiteId = 0xFF01, idf = Idf.HMAC_SHA512,
            normalize = Normalizer.NFC_CASEFOLD_V1, truncateBits = 15,
            projectedPopulation = 100_000, building = true)
    public byte[] codeIndex;

    public String kind;

    public RebuildSwitched() {}
}
