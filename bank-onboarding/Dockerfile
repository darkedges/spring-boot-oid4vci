# syntax=docker/dockerfile:1.7-labs
# Builds the bank portal from source, so the image never carries a stale jar from the host. The build context is the oid4vci
# repository root (docker-compose.bank.yml sets it).

FROM maven:3.9-eclipse-temurin-21 AS build
# Only POMs and the bank's sources are copied: never .env files, keys, Terraform state or the host's target folders. Maven reads every
# module's POM, though the bank depends on none of the other modules.
WORKDIR /build/oid4vci
COPY --parents pom.xml */pom.xml bank-onboarding/src ./
# Tests run in `make test`.
RUN --mount=type=cache,target=/root/.m2 \
    mvn -B -q -pl bank-onboarding -am package -DskipTests \
 && cp /build/oid4vci/bank-onboarding/target/bank-onboarding-0.1.0-SNAPSHOT.jar /build/bank.jar

FROM eclipse-temurin:21-jre
WORKDIR /app
COPY --from=build /build/bank.jar app.jar
USER 10001
EXPOSE 8094
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
