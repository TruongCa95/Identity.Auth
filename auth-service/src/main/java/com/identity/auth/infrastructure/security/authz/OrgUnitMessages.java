package com.identity.auth.infrastructure.security.authz;

/**
 * User-facing texts of organization unit administration (Vietnamese). Business classes never write such texts inline
 * (rule: keep messages in a constants class); placeholders are filled with {@link String#format}.
 */
public final class OrgUnitMessages {

    public static final String CODE_EXISTS = "Mã đơn vị '%s' đã tồn tại";
    public static final String CODE_INVALID = "Mã đơn vị gồm 1-30 ký tự A-Z, 0-9 hoặc _, bắt đầu bằng chữ cái";
    public static final String NAME_REQUIRED = "Tên đơn vị là bắt buộc";
    public static final String NAME_TOO_LONG = "Tên đơn vị tối đa 150 ký tự";
    public static final String STATUS_INVALID = "Trạng thái đơn vị phải là ACTIVE hoặc INACTIVE";
    public static final String UNIT_NOT_FOUND = "Không tìm thấy đơn vị";
    public static final String PARENT_NOT_FOUND = "Không tìm thấy đơn vị cha";
    public static final String PARENT_CYCLE = "Đơn vị cha không được là chính đơn vị này hoặc một đơn vị con của nó";
    public static final String UNIT_INACTIVE = "Đơn vị %s đang ngừng hoạt động";
    public static final String TYPE_NOT_FOUND = "Không tìm thấy loại đơn vị";
    public static final String TYPE_CODE_EXISTS = "Mã loại đơn vị '%s' đã tồn tại";
    public static final String TYPE_CODE_INVALID = "Mã loại đơn vị gồm 1-30 ký tự A-Z, 0-9 hoặc _, bắt đầu bằng chữ cái";
    public static final String TYPE_NAME_REQUIRED = "Tên loại đơn vị là bắt buộc";
    public static final String TYPE_NAME_TOO_LONG = "Tên loại đơn vị tối đa 100 ký tự";
    public static final String TYPE_IN_USE = "Loại đơn vị đang được dùng, hãy đổi loại của các đơn vị trước";
    public static final String USER_NOT_FOUND = "Không tìm thấy người dùng";
    public static final String ASSIGNMENT_INCOMPLETE = "Mỗi dòng cần role và đơn vị";
    public static final String ROLE_NOT_FOUND = "Role không tồn tại: %s";
    public static final String ROLE_TENANT_WIDE_ONLY = "Role %s chỉ gán được cho toàn tenant";
    public static final String ROLE_BEYOND_ACTOR = "Bạn chỉ gán hoặc bỏ được role có các quyền mà bạn đang giữ ở đơn vị đó: %s";

    public static final String DIRECTORY_UNIT_NEEDS_FILTER = "orgUnitId chỉ dùng cùng permission hoặc roles";

    private OrgUnitMessages() {
    }
}
