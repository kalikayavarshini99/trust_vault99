# syntax=docker/dockerfile:1

FROM eclipse-temurin:21-jdk-jammy AS build
WORKDIR /app

COPY mvnw pom.xml ./
COPY .mvn .mvn
RUN chmod +x mvnw && ./mvnw dependency:go-offline -B

COPY src src
RUN ./mvnw package -DskipTests -B

FROM eclipse-temurin:21-jre-jammy AS runtime
WORKDIR /app

ENV SPRING_PROFILES_ACTIVE=prod

RUN groupadd --system trustvault && useradd --system --gid trustvault trustvault
COPY --from=build /app/target/*.jar app.jar
COPY deployment/entrypoint.sh /app/entrypoint.sh
RUN sed -i 's/\r$//' /app/entrypoint.sh && chmod 755 /app/entrypoint.sh && chown trustvault:trustvault app.jar /app/entrypoint.sh

USER trustvault
EXPOSE 8080

ENTRYPOINT ["/app/entrypoint.sh"]
