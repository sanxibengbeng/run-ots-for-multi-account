#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import json
from datetime import datetime

# 配置
PROWLER_OUTPUT_FILE = "../prowler/output/prowler-output.json"
OUTPUT_DIR = "./output"

# 检查分组映射（简化版）
CHECK_GROUP_MAP = {
    'check112': ('iam', 'credentialleakage'), 'check113': ('iam', 'credentialleakage'),
    'check119': ('iam', 'credentialleakage'), 'check12': ('iam', 'credentialleakage'),
    'extra71': ('iam', 'credentialleakage'), 'extra7123': ('iam', 'credentialleakage'),
    'check11': ('iam', 'leastpriviledge'), 'check122': ('iam', 'leastpriviledge'),
    'check41': ('infra', 'publicaccess'), 'check42': ('infra', 'publicaccess'),
    'extra711': ('infra', 'publicaccess'), 'extra72': ('infra', 'publicaccess'),
    'check21': ('detection', 'audit'), 'check22': ('detection', 'audit'),
    'check118': ('detection', 'monitoring'), 'extra713': ('detection', 'monitoring'),
    'extra799': ('detection', 'monitoring'), 'extra729': ('data', 'encryption'),
    'extra735': ('data', 'encryption'), 'extra739': ('data', 'backup')
}

CATEGORY_TRANSLATE = {
    'iam': '身份和访问控制',
    'infra': '基础架构安全', 
    'detection': '安全监控',
    'data': '数据安全'
}

def get_category(finding):
    check_id = finding.get('check_id', '')
    if check_id in CHECK_GROUP_MAP:
        return CHECK_GROUP_MAP[check_id][0]
    return 'infra'

def load_prowler_output():
    if not os.path.exists(PROWLER_OUTPUT_FILE):
        # 创建测试数据
        return create_test_data()
    
    findings_by_check = {}
    account = "123456789012"
    count_fail = 0
    check_count = {'iam': 0, 'infra': 0, 'detection': 0, 'data': 0}
    failed_checks_by_category = {"iam": set(), "infra": set(), "detection": set(), "data": set()}

    try:
        with open(PROWLER_OUTPUT_FILE, "r") as f:
            for line in f:
                finding = json.loads(line)
                check_id = finding["Control"].split("]")[0][1:]
                finding['check_id'] = check_id
                account = finding["Account Number"]
                category = get_category(finding)
                
                if check_id not in findings_by_check:
                    findings_by_check[check_id] = []
                    check_count[category] += 1
                    
                if finding["Status"] == "FAIL":
                    count_fail += 1
                    findings_by_check[check_id].append(finding)
                    failed_checks_by_category[category].add(check_id)
    except Exception as e:
        print(f"读取文件失败: {e}")
        return create_test_data()

    count_failed_checks = len([k for k, v in findings_by_check.items() if v])
    count_total_checks = len(findings_by_check)

    return (findings_by_check, account, failed_checks_by_category, 
            count_fail, count_failed_checks, count_total_checks, check_count)

def create_test_data():
    """创建测试数据"""
    findings_by_check = {
        'check112': [{'Control': '[check112] IAM密钥检查', 'Service': 'IAM', 'Status': 'FAIL',
                     'Risk': '密钥泄露风险', 'Remediation': '启用MFA', 'Doc link': 'https://docs.aws.amazon.com',
                     'Message': '发现未启用MFA的用户', 'check_id': 'check112'}],
        'extra72': [{'Control': '[extra72] S3公开访问检查', 'Service': 'S3', 'Status': 'FAIL',
                    'Risk': '数据泄露风险', 'Remediation': '关闭公开访问', 'Doc link': 'https://docs.aws.amazon.com',
                    'Message': '发现公开访问的S3存储桶', 'check_id': 'extra72'}]
    }
    
    return (findings_by_check, "123456789012", 
            {"iam": {"check112"}, "infra": {"extra72"}, "detection": set(), "data": set()},
            2, 2, 10, {'iam': 5, 'infra': 3, 'detection': 1, 'data': 1})

def generate_html_report():
    """生成HTML格式报告"""
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    
    (findings_by_check, account, failed_checks_by_category, 
     count_fail, count_failed_checks, count_total_checks, check_count) = load_prowler_output()

    html_content = f"""
    <!DOCTYPE html>
    <html lang="zh-CN">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>安全配置检查报告</title>
        <style>
            body {{ font-family: "PingFang SC", "Microsoft YaHei", sans-serif; margin: 40px; line-height: 1.6; }}
            .title {{ text-align: center; font-size: 28px; margin-bottom: 30px; color: #333; }}
            .summary {{ background: #f5f5f5; padding: 20px; border-radius: 8px; margin-bottom: 30px; }}
            .section {{ margin-bottom: 30px; }}
            .section h2 {{ color: #2c3e50; border-bottom: 2px solid #3498db; padding-bottom: 10px; }}
            .finding {{ background: #fff; border: 1px solid #ddd; border-radius: 5px; margin-bottom: 20px; }}
            .finding-header {{ background: #34495e; color: white; padding: 10px; font-weight: bold; }}
            .finding-table {{ width: 100%; border-collapse: collapse; }}
            .finding-table th {{ background: #ecf0f1; padding: 10px; text-align: left; border: 1px solid #bdc3c7; }}
            .finding-table td {{ padding: 10px; border: 1px solid #bdc3c7; vertical-align: top; }}
            .stats {{ display: flex; justify-content: space-around; margin: 20px 0; }}
            .stat-box {{ text-align: center; padding: 15px; background: #ecf0f1; border-radius: 5px; }}
            .stat-number {{ font-size: 24px; font-weight: bold; color: #e74c3c; }}
            .stat-label {{ font-size: 14px; color: #7f8c8d; }}
        </style>
    </head>
    <body>
        <h1 class="title">安全配置检查报告</h1>
        
        <div class="summary">
            <p>本次安全扫描从身份和访问控制、基础架构安全、安全监控以及数据安全四个维度对您的账号（{account}）进行了{count_total_checks}项安全配置检查，其中{count_failed_checks}项存在潜在的安全风险，占总检查项的{count_failed_checks/count_total_checks*100:.1f}%。</p>
        </div>

        <div class="stats">
            <div class="stat-box">
                <div class="stat-number">{count_total_checks}</div>
                <div class="stat-label">总检查项</div>
            </div>
            <div class="stat-box">
                <div class="stat-number">{count_failed_checks}</div>
                <div class="stat-label">失败项目</div>
            </div>
            <div class="stat-box">
                <div class="stat-number">{count_total_checks - count_failed_checks}</div>
                <div class="stat-label">通过项目</div>
            </div>
            <div class="stat-box">
                <div class="stat-number">{(count_total_checks - count_failed_checks)/count_total_checks*100:.1f}%</div>
                <div class="stat-label">通过率</div>
            </div>
        </div>

        <div class="section">
            <h2>身份和访问控制</h2>
            <p>进行云上安全建设时，应当特别注意身份管理与权限控制相关的安全配置，尤其是IAM相关的配置。不恰当的IAM授权及密钥管理可能直接导致您的云环境被恶意人员所接管。</p>
            {"<p>检查项目全部通过。</p>" if len(failed_checks_by_category["iam"]) == 0 else "<p>检测到IAM相关安全风险，请查看下方详细问题列表。</p>"}
        </div>

        <div class="section">
            <h2>基础架构安全</h2>
            <p>基础设施保护是信息安全建设的关键组成部分之一。本次扫描针对您账户中是否存在可由公网进行网络访问的资源进行了检测。</p>
            {"<p>本次扫描在您的账号中未发现暴露给公网的资源。</p>" if len(failed_checks_by_category["infra"]) == 0 else "<p>检测到部分配置允许从任意IP地址对资源进行访问，请仔细检查并关闭非必要的公开访问。</p>"}
        </div>

        <div class="section">
            <h2>安全监控</h2>
            <p>通过合理的配置安全监控，您可以识别潜在安全配置错误、威胁或意外行为。</p>
        </div>

        <div class="section">
            <h2>数据安全</h2>
            <p>在进行数据安全建设时，应对各级别的数据制定恰当的保护控制措施。加密作为一种行之有效的数据保护技术手段，可极大降低真实数据泄露的可能性。</p>
        </div>

        <div class="section">
            <h2>问题列表</h2>
    """

    # 添加问题详情
    finding_cnt = 1
    for check_id, findings in findings_by_check.items():
        if findings:
            finding = findings[0]
            html_content += f"""
            <div class="finding">
                <div class="finding-header">问题 {finding_cnt}</div>
                <table class="finding-table">
                    <tr><th>检查名称</th><td>{finding["Control"].split("]")[1].lstrip()}</td></tr>
                    <tr><th>安全维度</th><td>{CATEGORY_TRANSLATE[get_category(finding)]}</td></tr>
                    <tr><th>检查编号</th><td>{check_id}</td></tr>
                    <tr><th>资源类型</th><td>{finding["Service"]}</td></tr>
                    <tr><th>威胁描述</th><td>{finding["Risk"]}</td></tr>
                    <tr><th>缓解措施</th><td>{finding["Remediation"]}</td></tr>
                    <tr><th>参考文档</th><td><a href="{finding["Doc link"]}" target="_blank">{finding["Doc link"]}</a></td></tr>
                    <tr><th>检查结果</th><td>{"<br>".join([x["Message"] for x in findings])}</td></tr>
                </table>
            </div>
            """
            finding_cnt += 1

    html_content += """
        </div>
    </body>
    </html>
    """

    # 保存HTML文件
    html_path = os.path.join(OUTPUT_DIR, f"安全配置检查报告-{account}-{datetime.now().strftime('%Y%m%d-%H%M%S')}.html")
    with open(html_path, 'w', encoding='utf-8') as f:
        f.write(html_content)
    
    print(f"HTML报告已生成：{html_path}")
    print("您可以:")
    print("1. 在浏览器中打开HTML文件查看报告")
    print("2. 使用浏览器的打印功能将HTML转换为PDF")
    print("3. 使用在线HTML转PDF工具")

if __name__ == "__main__":
    generate_html_report()
