package com.trustvault.config;

import java.time.Duration;
import java.util.concurrent.TimeUnit;
import org.mongodb.spring.session.AbstractMongoSessionConverter;
import org.mongodb.spring.session.JdkMongoSessionConverter;
import org.mongodb.spring.session.MongoIndexedSessionRepository;
import org.mongodb.spring.session.config.annotation.web.http.EnableMongoHttpSession;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.mongodb.autoconfigure.MongoClientSettingsBuilderCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.mongodb.MongoDatabaseFactory;
import org.springframework.data.mongodb.MongoTransactionManager;
import org.springframework.data.mongodb.core.convert.MappingMongoConverter;
import org.springframework.data.mongodb.gridfs.GridFsTemplate;
import org.springframework.session.config.SessionRepositoryCustomizer;
import org.springframework.session.web.http.CookieSerializer;
import org.springframework.session.web.http.DefaultCookieSerializer;

/**
 * MongoDB transaction manager, GridFS bucket, and server-side MongoDB Spring Session configuration.
 */
@Configuration
@EnableMongoHttpSession
public class MongoConfig {

    @Bean
    public MongoClientSettingsBuilderCustomizer mongoPoolCustomizer() {
        return builder -> builder
                .applyToConnectionPoolSettings(pool -> pool
                        .minSize(0)
                        .maxSize(20)
                        .maxConnectionIdleTime(2, TimeUnit.MINUTES)
                        .maxConnectionLifeTime(15, TimeUnit.MINUTES))
                .applyToSocketSettings(socket -> socket
                        .connectTimeout(10, TimeUnit.SECONDS)
                        .readTimeout(30, TimeUnit.SECONDS))
                .applyToClusterSettings(cluster -> cluster
                        .serverSelectionTimeout(15, TimeUnit.SECONDS));
    }

    @Bean
    public MongoTransactionManager transactionManager(MongoDatabaseFactory dbFactory) {
        return new MongoTransactionManager(dbFactory);
    }

    @Bean
    public GridFsTemplate gridFsTemplate(
            MongoDatabaseFactory dbFactory,
            MappingMongoConverter converter,
            @Value("${spring.data.mongodb.gridfs.bucket:vault}") String bucketName) {
        return new GridFsTemplate(dbFactory, converter, bucketName);
    }

    @Bean
    public AbstractMongoSessionConverter mongoSessionConverter(VaultProperties properties) {
        Duration idleTimeout = Duration.ofMinutes(properties.getSession().getIdleTimeoutMinutes());
        return new JdkMongoSessionConverter(idleTimeout);
    }

    @Bean
    public SessionRepositoryCustomizer<MongoIndexedSessionRepository> sessionRepositoryCustomizer(
            VaultProperties properties) {
        Duration idleTimeout = Duration.ofMinutes(properties.getSession().getIdleTimeoutMinutes());
        return repo -> repo.setDefaultMaxInactiveInterval(idleTimeout);
    }

    @Bean
    public CookieSerializer cookieSerializer(VaultProperties properties) {
        VaultProperties.SessionProperties sessionProps = properties.getSession();
        DefaultCookieSerializer serializer = new DefaultCookieSerializer();
        serializer.setCookieName(sessionProps.getCookieName());
        serializer.setUseHttpOnlyCookie(true);
        serializer.setSameSite("Lax");
        serializer.setCookiePath("/");
        serializer.setUseSecureCookie(sessionProps.isSecureCookie());
        return serializer;
    }
}
