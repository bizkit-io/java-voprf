import com.vanniktech.maven.publish.JavadocJar
import com.vanniktech.maven.publish.KotlinJvm
import com.vanniktech.maven.publish.SourcesJar
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
  alias(libs.plugins.kotlin.jvm)
  alias(libs.plugins.maven.publish)
  jacoco
}

group = "io.bizkit"
version = "0.1.0"

// Java 11 bytecode keeps the library usable on Android.
java {
  sourceCompatibility = JavaVersion.VERSION_11
  targetCompatibility = JavaVersion.VERSION_11
}

kotlin {
  explicitApi()
  compilerOptions {
    jvmTarget.set(JvmTarget.JVM_11)
  }
}

tasks.test {
  finalizedBy(tasks.jacocoTestReport)
}

tasks.jacocoTestReport {
  reports {
    xml.required.set(true)
  }
}

dependencies {
  implementation(libs.bouncycastle.bcprov)
  testImplementation(libs.junit)
  testImplementation(libs.org.json)
}

mavenPublishing {
  configure(KotlinJvm(javadocJar = JavadocJar.Empty(), sourcesJar = SourcesJar.Sources()))
  publishToMavenCentral()
  // Maven Central rejects unsigned uploads, so this only lets local publishing work without a key.
  if (providers.gradleProperty("signingInMemoryKey").isPresent || providers.gradleProperty("signing.keyId").isPresent) {
    signAllPublications()
  }
  coordinates("io.bizkit", "voprf", version.toString())

  pom {
    name.set("voprf")
    description.set("Verifiable oblivious pseudorandom functions (RFC 9497) with the ristretto255-SHA512 and P384-SHA384 suites.")
    inceptionYear.set("2026")
    url.set("https://github.com/bizkit-io/java-voprf")
    licenses {
      license {
        name.set("MIT")
        url.set("https://opensource.org/license/mit")
        distribution.set("repo")
      }
    }
    developers {
      developer {
        id.set("bizkit-io")
        name.set("Bizkit")
        url.set("https://github.com/bizkit-io")
      }
    }
    scm {
      url.set("https://github.com/bizkit-io/java-voprf")
      connection.set("scm:git:https://github.com/bizkit-io/java-voprf.git")
      developerConnection.set("scm:git:ssh://git@github.com/bizkit-io/java-voprf.git")
    }
  }
}
