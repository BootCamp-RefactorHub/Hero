package com.c4.hero.common.redis;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.serializer.JacksonJsonRedisSerializer;
import org.springframework.data.redis.serializer.StringRedisSerializer;

@Configuration
public class RedisConfig {

    /**
     * redis와 소통하기 위한 객체
     * 직렬화의 필요성:
     *      redis와 java는 서로 다른 시스템으로 각자의 언어를 모르기 때문에
     *      이를 중간에 번역하기 위한 과정
     * afterPropertiesSet():
     *      설정을 마친 후, 사용 준비를 완료하기 위해 최종적으로 초기화 하는 메서드
     *      내부 동작:
     *          1. 설정 검증: RedisConnectionFactory가 제대로 설정 되었는지 직렬화 설정이 Null이 아닌지  등 필수 설정값 확인
     *          2. 내부 헬퍼 초기화: 설정된 직렬화 정보들을 실제 내부 객체들로 초기화
     *          3. 사용 준비 완료: redisTemplate 객체를 Redis와 통신할 수 있는 상태가 됨
     */
    @Bean
    public RedisTemplate<String, Object> redisTemplate(RedisConnectionFactory connectionFactory) {
        RedisTemplate<String, Object> template = new RedisTemplate<>();
        template.setConnectionFactory(connectionFactory);

        // 직렬화 1:1 저장 자료구조
        template.setKeySerializer(new StringRedisSerializer());
        template.setValueSerializer(new JacksonJsonRedisSerializer<>(Object.class));

        // hash 직렬화: 1:n 저장 자료구조
        template.setHashKeySerializer(new StringRedisSerializer());
        template.setHashValueSerializer(new JacksonJsonRedisSerializer<>(Object.class));

        template.afterPropertiesSet();
        return template;
    }

}
