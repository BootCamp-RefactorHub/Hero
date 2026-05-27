package com.c4.hero.domain.auth.dto.response;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;

@Getter
@NoArgsConstructor
@AllArgsConstructor
@Builder

public class UserProfileResponseDTO {
    private String account;
    private Integer employeeId;
    private String employeeNumber;
    private String employeeName;
    private Integer departmentId;
    private String departmentName;
    private Integer gradeId;
    private String gradeName;
    private Integer jobTitleId;
    private String jobTitleName;
    private String imagePath;

}
