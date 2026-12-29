package dev.fieldseal.hibernate.fixture;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.util.UUID;

/**
 * An entity with no encrypted or index attribute. The walker still sees its statements, because
 * it runs on every statement of the session factory, so it must serve all of them (#487).
 */
@Entity
@Table(name = "qr_plain")
public class Plain {
    @Id
    public UUID id;

    public String status;

    public byte[] bytes;

    public Plain() {}

    public Plain(String status) {
        this.id = UUID.randomUUID();
        this.status = status;
    }
}
