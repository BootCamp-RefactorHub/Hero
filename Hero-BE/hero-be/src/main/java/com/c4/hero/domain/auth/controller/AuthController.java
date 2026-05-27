package com.c4.hero.domain.auth.controller;

import com.c4.hero.common.response.CustomResponse;
import com.c4.hero.domain.auth.dto.UserProfileCacheDTO;
import com.c4.hero.domain.auth.dto.response.UserProfileResponseDTO;
import com.c4.hero.domain.auth.service.AuthService;
import com.c4.hero.domain.auth.security.JwtUtil;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

/**
 * <pre>
 * Class Name: AuthController
 * Description: 인증 관련 API를 처리하는 컨트롤러 (토큰 재발급, 로그아웃 등)
 *
 * History
 * 2025-12-09 (이승건) 최초 작성
 * 2025-12-10 (이승건) Refresh Token을 쿠키에서 읽도록 수정
 * 2025-12-10 (이승건) 로그아웃 기능 추가
 * 2026/01/07 (승건) 스웨거 작성
 * </pre>
 *
 * @author 이승건
 * @version 1.1
 */
@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
@Slf4j
@Tag(name = "인증 API", description = "인증(로그인, 로그아웃, 토큰 재발급) 관련 API")
public class AuthController {

    private final AuthService authService;
    private final JwtUtil jwtUtil;
    /**
     * 토큰 검증을 위한 테스트 메소드
     *
     * @return "test success" 문자열
     */
    @Operation(summary = "토큰 검증 테스트", description = "토큰의 유효성을 검증하고 포함된 정보를 로그로 출력합니다.")
    @GetMapping("/test")
    public String test(HttpServletRequest request) {

        String token = jwtUtil.resolveToken(request);

        log.info("토큰 정보 확인");

        log.info(jwtUtil.getUsername(token));
        log.info(jwtUtil.getEmployeeId(token).toString());
        log.info(jwtUtil.getEmployeeNumber(token));
        log.info(jwtUtil.getEmployeeName(token));
        log.info(jwtUtil.getDepartmentId(token).toString());
        log.info(jwtUtil.getDepartmentName(token));
        log.info(jwtUtil.getGradeId(token).toString());
        log.info(jwtUtil.getGradeName(token));
        log.info(jwtUtil.getJobTitleId(token).toString());
        log.info(jwtUtil.getJobTitleName(token));

        return "test success";
    }


    /**
     * Access Token 재발급
     *
     * @param refreshToken HttpOnly 쿠키에 담긴 Refresh Token
     * @return 새로 발급된 Access Token
     */
    @Operation(summary = "Access Token 재발급", description = "Refresh Token을 사용하여 새로운 Access Token을 발급합니다.")
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "재발급 성공",
                    content = @Content(schema = @Schema(implementation = CustomResponse.class))),
            @ApiResponse(responseCode = "401", description = "유효하지 않은 Refresh Token", content = @Content)
    })
    @PostMapping("/refresh")
    public ResponseEntity<CustomResponse<Map<String, String>>> refreshAccessToken(
            HttpServletResponse response,
            @CookieValue(JwtUtil.REFRESH_TOKEN_COOKIE_NAME) String refreshToken) {


        String newAccessToken = authService.refreshAccessToken(response,refreshToken);

        // 새로 발급된 Access Token을 응답 본문에 담아 반환
        Map<String, String> responseBody = Map.of("accessToken", newAccessToken);
        return ResponseEntity.ok(CustomResponse.success(responseBody));
    }

    /**
     * 로그아웃
     *
     * @param refreshToken HttpOnly 쿠키에 담긴 Refresh Token
     * @return 성공 메시지
     */
    @Operation(summary = "로그아웃", description = "Refresh Token 쿠키를 만료시켜 로그아웃 처리합니다.")
    @ApiResponses(value = {
            @ApiResponse(responseCode = "200", description = "로그아웃 성공",
                    content = @Content(schema = @Schema(implementation = CustomResponse.class)))
    })
    @PostMapping("/logout")
    public ResponseEntity<CustomResponse<Void>> logout(
            HttpServletResponse response,
            @CookieValue(JwtUtil.REFRESH_TOKEN_COOKIE_NAME) String refreshToken
    ) {
        // Refresh Token이 담긴 쿠키를 만료시켜 클라이언트에서 삭제하도록 함
        authService.logout(response, refreshToken);
        return ResponseEntity.ok(CustomResponse.success());
    }


    /**
     * 현재 redis에 refresh가 있는 회원 조회
     */
    @GetMapping("/redis/refresh")
    public ResponseEntity<CustomResponse<List<UserProfileResponseDTO>>> getActiveRefreshTokens() {
        List<UserProfileResponseDTO> result = authService.getActiveRefreshTokens();

        return ResponseEntity.ok(CustomResponse.success(result));
    }
    /**
     * redis에서 refresh token 삭제 -> access 토큰 만료시 로그아웃 됨
     */
    @DeleteMapping("/redis/refresh/{account}")
    public ResponseEntity<CustomResponse<Void>> deleteRefreshToken(@PathVariable String account) {

        authService.deleteRefreshToken(account);
        return ResponseEntity.ok(CustomResponse.success());
    }
}