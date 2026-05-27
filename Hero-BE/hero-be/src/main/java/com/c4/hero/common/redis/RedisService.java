package com.c4.hero.common.redis;


import lombok.RequiredArgsConstructor;
import org.springframework.data.redis.connection.RedisConnection;
import org.springframework.data.redis.core.Cursor;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.ScanOptions;
import org.springframework.stereotype.Service;
import tools.jackson.databind.ObjectMapper;

import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.TimeUnit;

@Service
@RequiredArgsConstructor
public class RedisService {

    private final RedisTemplate<String, Object> redisTemplate;
    private final ObjectMapper objectMapper;
    // 데이터 저장
    public void setValue(String key, Object data, long timeout, TimeUnit unit) {
        redisTemplate.opsForValue().set(key, data, timeout, unit);
    }

    // 데이터 삭제
    public Boolean deleteValue(String key) {
        return redisTemplate.delete(key);
    }

    //데이터 조회
    public <T> T getValue(String key, Class<T> classType) {
        Object value = redisTemplate.opsForValue().get(key);

        if (value == null) {
            return null;
        }

        // Redis에서 JSON을 꺼내서 원하는 객체로 변환
        return objectMapper.convertValue(value, classType);
    }

    /**
     * 특정 패턴에 맞는 모든 키를 조회합니다. (SCAN 사용)
     *
     * @param pattern 조회할 키 패턴 (예: "RT:*")
     * @return 패턴에 맞는 키들의 Set
     */
    public Set<String> getKeysByPattern(String pattern) {
        Set<String> keys = new HashSet<>();

        // redisTemplate을 통해 SCAN 명령을 직접 실행
        redisTemplate.execute((RedisConnection connection) -> {
            // count(1000): 한 번에 1000개씩 스캔하여 성능 최적화
            ScanOptions options = ScanOptions.scanOptions().match(pattern).count(1000).build();

            try (Cursor<byte[]> cursor = connection.scan(options)) {
                while (cursor.hasNext()) {
                    // byte[]로 반환된 키를 UTF-8 문자열로 변환하여 Set에 추가
                    keys.add(new String(cursor.next(), StandardCharsets.UTF_8));
                }
            }
            return null; // 결과는 외부의 Set에 담았으므로 null 반환
        });

        return keys;
    }
}
