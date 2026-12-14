import pytest

from app.services.fingerprint import analyze


class TestHeaderRules:
    @pytest.mark.parametrize(
        "header,value,expected",
        [
            ("Server", "nginx/1.18.0", "nginx 1.18.0"),
            ("Server", "Apache/2.4.41 (Ubuntu)", "Apache 2.4.41"),
            ("Server", "Microsoft-IIS/10.0", "Microsoft-IIS 10.0"),
            ("Server", "openresty", "openresty"),
            ("X-Powered-By", "PHP/7.4.3", "PHP 7.4.3"),
            ("X-Powered-By", "Express", "Express"),
            ("X-AspNet-Version", "4.0.30319", "ASP.NET 4.0.30319"),
        ],
    )
    def test_server_and_powered_by(self, header, value, expected):
        result = analyze({header: value})
        assert expected in result.tech

    def test_powered_by_field_keeps_raw_value(self):
        """`powered_by` 单独留一份原文:模板渲染后的 tech 会丢细节(补丁号、运行环境)。"""
        result = analyze({"X-Powered-By": "PHP/7.4.3"})
        assert result.powered_by == "PHP/7.4.3"

    @pytest.mark.parametrize(
        "header,value,expected",
        [
            ("CF-RAY", "8a1b2c3d4e5f-SJC", "Cloudflare"),
            ("X-Akamai-Transformed", "9 - 0 pmb=mRUM,1", "Akamai"),
            ("X-Varnish", "123456", "Varnish"),
            ("X-Sucuri-ID", "12345", "Sucuri"),
            ("X-Cache", "Hit from cloudfront", "CloudFront"),
            ("X-Amz-Cf-Id", "abc", "CloudFront"),
            ("Via", "1.1 3a2b4c.cloudfront.net (CloudFront)", "CloudFront"),
        ],
    )
    def test_cdn_headers(self, header, value, expected):
        assert expected in analyze({header: value}).tech

    def test_header_lookup_is_case_insensitive(self):
        """普通 dict 的键大小写不受控;漏读一个 Server 头会表现成"没识别出技术栈"。"""
        assert "nginx 1.18.0" in analyze({"sErVeR": "nginx/1.18.0"}).tech


class TestCookies:
    def test_cookie_names_only(self):
        """cookie 值可能是会话令牌,绝不能进报告 —— 这里断言只留名字。"""
        result = analyze(
            {"Set-Cookie": "PHPSESSID=deadbeefsecret; path=/; HttpOnly"},
        )
        assert result.cookies == ["PHPSESSID"]
        assert "deadbeefsecret" not in " ".join(result.cookies)
        assert "PHP" in result.tech

    def test_multiple_set_cookie_headers(self):
        class MultiHeaders(dict):
            def get_list(self, name):
                return [
                    "JSESSIONID=abc; Path=/",
                    "csrftoken=xyz; Path=/",
                ]

        result = analyze(MultiHeaders())
        assert result.cookies == ["JSESSIONID", "csrftoken"]
        assert "Java Servlet" in result.tech
        assert "Django" in result.tech

    def test_cookie_expires_comma_does_not_split_name(self):
        """cookie 的 Expires 里也有逗号,按逗号切会把值切成半个名字。"""
        result = analyze(
            {"Set-Cookie": "laravel_session=abc; expires=Wed, 21 Oct 2026 07:28:00 GMT; path=/"}
        )
        assert result.cookies == ["laravel_session"]
        assert "Laravel" in result.tech

    def test_cookie_count_is_bounded(self):
        headers = {"Set-Cookie": "; ".join(f"c{i}=v" for i in range(20))}
        assert len(analyze(headers).cookies) <= 8


class TestBodyRules:
    @pytest.mark.parametrize(
        "body,expected",
        [
            ("<html><link href='/wp-content/themes/x.css'>", "WordPress"),
            ("<html><script src='/_nuxt/abc.js'>", "Nuxt"),
            ("<div id='__NEXT_DATA__'></div>", "Next.js"),
            ("<form><input name='csrfmiddlewaretoken'></form>", "Django"),
            ("<app-root ng-version='17.0.0'>", "Angular"),
            ("<input type='hidden' name='__VIEWSTATE'>", "ASP.NET WebForms"),
        ],
    )
    def test_body_signatures(self, body, expected):
        assert expected in analyze({}, body).tech

    def test_meta_generator(self):
        body = '<meta name="generator" content="WordPress 6.4.2">'
        assert "WordPress 6.4.2" in analyze({}, body).tech

    def test_generator_with_single_quotes_and_attrs(self):
        body = "<META content='Joomla! 4.0' name='generator'>"
        assert "Joomla! 4.0" in analyze({}, body).tech

    def test_body_only_first_slice_is_scanned(self):
        """正文规则只看前 16 KiB:特征都在开头,大页面跑全文正则纯属浪费。"""
        padding = "x" * 20000
        body = padding + "<html><link href='/wp-content/x.css'>"
        assert "WordPress" not in analyze({}, body).tech


class TestRobustness:
    def test_empty_inputs(self):
        result = analyze({}, "")
        assert result.tech == []
        assert result.powered_by is None
        assert result.cookies == []

    def test_tech_is_deduped(self):
        result = analyze({"Server": "nginx", "X-Powered-By": "nginx"})
        assert result.tech.count("nginx") == 1

    def test_tech_is_bounded(self):
        headers = {"Server": "nginx"}
        body = "".join(
            marker
            for marker in (
                "/wp-content/",
                "/sites/default/files/",
                "/media/jui/",
                "__NEXT_DATA__",
                "__NUXT__",
                "ng-version=",
                "data-reactroot",
                "csrfmiddlewaretoken",
                "__VIEWSTATE",
                "Swagger UI",
                "grafanaBootData",
                "kibanaWelcomeView",
                "jenkins-head-icon",
                "gitlab-x",
                "phpMyAdmin",
                "Webmin",
            )
        )
        assert len(analyze(headers, body).tech) <= 12

    def test_non_mapping_headers_do_not_raise(self):
        """探活拿到的响应头可能是任何东西;指纹模块不许成为整次探活失败的原因。"""
        result = analyze(None, "")  # type: ignore[arg-type]
        assert result.tech == []

    def test_oversized_header_value_is_ignored(self):
        """畸形超长头部不该被写进报告(它会被 JSON 化并落盘)。"""
        result = analyze({"Server": "a" * 500})
        assert all(len(item) <= 60 for item in result.tech)
