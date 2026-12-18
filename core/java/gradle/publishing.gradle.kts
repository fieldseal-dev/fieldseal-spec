// Maven Central publishing (tools/release/README.md), applied to each module of core/java and to
// adapters/hibernate. `publishMavenPublicationToBundleRepository` writes the jars, POMs and
// checksums, unsigned, into the root build's build/central-bundle; build_dists.py zips that into
// the release's Central bundle, and release.yml's publish job signs it and uploads it.
apply(plugin = "maven-publish")

configure<JavaPluginExtension> {
    // Maven Central requires both next to every jar.
    withSourcesJar()
    withJavadocJar()
}

// The same bytes from the same commit, so SHA256SUMS can be checked by rebuilding.
tasks.withType<AbstractArchiveTask>().configureEach {
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
}

// Broken references still fail the javadoc jar; only the missing-comment warnings are off.
tasks.named<Javadoc>("javadoc") {
    (options as StandardJavadocDocletOptions).addBooleanOption("Xdoclint:all,-missing", true)
}

// Maven Central shows the POM and nothing else, so the README and LICENSE travel inside the
// jar, where check_release_conditions.py reads them (PRD §8 conditions 3 and 4).
tasks.named<Jar>("jar") {
    into("META-INF") {
        from(rootDir.resolve("README.md"), rootDir.resolve("../../LICENSE"))
    }
}

// PRD §8 condition 3: the registry description opens with the warning.
val warning = "EXPERIMENTAL, NOT INDEPENDENTLY REVIEWED, NOT FOR PRODUCTION DATA."
val about = mapOf(
    "fieldseal-core" to "Field-level encryption for JVM applications, in a format the Fieldseal Python and TypeScript cores also read.",
    "fieldseal-core-testing" to "Test support for the Fieldseal Java core: encryptWithMaterials, which refuses to run outside FIELDSEAL_TEST_MODE=1.",
    "fieldseal-hibernate" to "Transparent field-level encryption for Hibernate ORM 7.4, over the Fieldseal Java core.",
)
val repo = "https://github.com/fieldseal-dev/fieldseal-spec"

configure<PublishingExtension> {
    publications.create<MavenPublication>("maven") {
        from(components["java"])
        pom {
            name.set(project.name)
            description.set("$warning ${about.getValue(project.name)}")
            url.set(repo)
            licenses {
                license {
                    name.set("Apache-2.0")
                    url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                }
            }
            developers {
                developer {
                    id.set("fieldseal-dev")
                    name.set("Fieldseal maintainers")
                    url.set("https://github.com/fieldseal-dev")
                }
            }
            scm {
                url.set(repo)
                connection.set("scm:git:$repo.git")
                developerConnection.set("scm:git:$repo.git")
            }
        }
    }
    repositories {
        maven {
            name = "bundle"
            url = uri(rootProject.layout.buildDirectory.dir("central-bundle"))
        }
    }
}
