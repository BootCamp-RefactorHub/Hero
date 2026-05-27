package com.c4.hero.domain.auth.service;

import com.c4.hero.common.exception.BusinessException;
import com.c4.hero.common.exception.ErrorCode;
import com.c4.hero.common.redis.RedisService;
import com.c4.hero.domain.auth.dto.UserProfileCacheDTO;
import com.c4.hero.domain.auth.dto.response.UserProfileResponseDTO;
import com.c4.hero.domain.auth.security.CustomUserDetails;
import com.c4.hero.domain.auth.security.JwtUtil;
import com.c4.hero.domain.employee.repository.EmployeeAccountRepository;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * <pre>
 * Class Name: AuthServiceImpl
 * Description: AuthService의 구현체
 *
 * History
 * 2025/12/09 (이승건) 최초 작성
 * 2026/05/25 (이승건) redis 검증 추가
 * </pre>
 *
 * @author 이승건
 * @version 1.0
 */
@Service
@RequiredArgsConstructor
@Slf4j
@Transactional(readOnly = true)
public class AuthServiceImpl implements AuthService {

    private final EmployeeAccountRepository accountRepository;
    private final JwtUtil jwtUtil;
    private final RedisService redisService;

    /**
     * 사용자 이름(계정 ID)으로 사용자 정보를 조회하여 UserDetails 객체로 반환합니다.
     * {@inheritDoc}
     *
     * @param username 사용자 이름 (계정 ID)
     * @return 조회된 사용자 정보를 담은 UserDetails 객체
     * @throws UsernameNotFoundException 사용자를 찾을 수 없거나 권한 정보가 없는 경우
     */
    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        return accountRepository.findByAccountWithRoles(username)
                .map(CustomUserDetails::new)
                .orElseThrow(() -> new UsernameNotFoundException("사용자를 찾을 수 없습니다: " + username));
    }

    /**
     * Refresh Token을 사용하여 새로운 Access Token을 발급합니다.
     * {@inheritDoc}
     *
     * @param response
     * @param refreshToken 유효한 Refresh Token
     * @return 새로 발급된 Access Token
     * @throws BusinessException Refresh Token이 유효하지 않을 경우
     */
    @Override
    @Transactional
    public String refreshAccessToken(HttpServletResponse response, String refreshToken) {
        // 1. Refresh Token 유효성 검증
        if (!jwtUtil.validateToken(refreshToken)) {
            throw new BusinessException(ErrorCode.INVALID_REFRESH_TOKEN);
        }

        // 2. Refresh Token에서 사용자 정보(username) 추출
        String username = jwtUtil.getUsername(refreshToken);

        // 추가. redis 검증
        String refreshRedisKey = "RT: " + username;
        String refreshRedisValue = redisService.getValue(refreshRedisKey, String.class);
        if (refreshRedisValue == null || !refreshRedisValue.equals(refreshToken)) {
            // refreshToken이 redis에 저장된 값과 다르거나 redis에 저장되어 있지 않다면 취소 시킴
            // 쿠키도 삭제
            response.addCookie(createExpiredCookie());
            throw new BusinessException(ErrorCode.INVALID_REFRESH_TOKEN);
        }

        // 3. DB에서 최신 사용자 정보 조회
        UserDetails userDetails = loadUserByUsername(username);

        // 4. 새로운 Access Token 생성을 위한 Authentication 객체 생성
        Authentication authentication = new UsernamePasswordAuthenticationToken(
                userDetails, null, userDetails.getAuthorities());

        // 5. 새로운 Access Token 생성 및 반환
        return jwtUtil.createAccessToken(authentication);
    }

    @Override
    public void logout(HttpServletResponse response, String refreshToken) {
        String username = jwtUtil.getUsername(refreshToken);

        // 1. 리프레시 토큰 삭제
        String refreshRedisKey = "RT: " + username;
        Boolean isDeleted = redisService.deleteValue(refreshRedisKey);
        log.info("Redis 키 삭제 시도: key = {}, 삭제 성공 여부 = {}", refreshRedisKey, isDeleted);
        // 2. 유저 정보 삭제
        String userProfileKey = "UP: " + username;
        isDeleted = redisService.deleteValue(userProfileKey);
        log.info("Redis 키 삭제 시도: key = {}, 삭제 성공 여부 = {}", refreshRedisKey, isDeleted);


        // httponly 쿠키 삭제
        response.addCookie(createExpiredCookie());

    }

    @Override
    public List<UserProfileResponseDTO> getActiveRefreshTokens() {

        Set<String> keys = redisService.getKeysByPattern("RT: *");

        List<UserProfileResponseDTO> response = new ArrayList<>();
        for (String key: keys) {

            String userProfileKey = "UP: " + key.split(" ")[1];
            UserProfileCacheDTO dto = redisService.getValue(userProfileKey, UserProfileCacheDTO.class);
            log.info("-------------------------------------");
            log.info("userProfileKey: {}", userProfileKey);
            log.info("userInfo: {}", dto);
            UserProfileResponseDTO responseDTO = UserProfileResponseDTO.builder()
                    .account(key)
                    .employeeId(dto.getEmployeeId())
                    .employeeNumber(dto.getEmployeeNumber())
                    .employeeName(dto.getEmployeeName())
                    .departmentId(dto.getDepartmentId())
                    .departmentName(dto.getDepartmentName())
                    .gradeId(dto.getGradeId())
                    .gradeName(dto.getGradeName())
                    .jobTitleId(dto.getJobTitleId())
                    .jobTitleName(dto.getJobTitleName())
                    .imagePath(dto.getImagePath())
                    .build();

            response.add(responseDTO);
        }


        return response;
    }

    @Override
    public void deleteRefreshToken(String account) {
        // 1. 리프레시 토큰 삭제
        String refreshRedisKey = "RT: " + account;
        Boolean isDeleted = redisService.deleteValue(refreshRedisKey);
        log.info("Redis 키 삭제 시도: key = {}, 삭제 성공 여부 = {}", refreshRedisKey, isDeleted);
        // 2. 유저 정보 삭제
        String userProfileKey = "UP: " + account;
        isDeleted = redisService.deleteValue(userProfileKey);
        log.info("Redis 키 삭제 시도: key = {}, 삭제 성공 여부 = {}", refreshRedisKey, isDeleted);

    }


    /**
     * 만료된 쿠키를 생성하여 클라이언트의 Refresh Token 쿠키를 삭제
     * @return 만료된 쿠키 객체
     */
    private Cookie createExpiredCookie() {
        Cookie cookie = new Cookie(JwtUtil.REFRESH_TOKEN_COOKIE_NAME, null);
        cookie.setMaxAge(0); // 쿠키 만료 시간을 0으로 설정하여 즉시 삭제
        cookie.setPath("/");
        return cookie;
    }
}
