"""Report generator module for leaklens"""

import json
import pathlib
import typing
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Dict, List, Optional, Any

from .entity import URLNode, Secret


class ReportGenerator(ABC):
    """Base class for report generators"""

    def __init__(self, output_dir: pathlib.Path):
        """
        Initialize the report generator
        :param output_dir: Directory to save the report
        """
        self.output_dir = output_dir
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")

    @abstractmethod
    def generate(self, data: Dict[str, Any], output_file: Optional[pathlib.Path] = None) -> pathlib.Path:
        """
        Generate a report
        :param data: Scan results data
        :param output_file: Optional output file path
        :return: Path to the generated report
        """
        pass


class JSONReportGenerator(ReportGenerator):
    """JSON report generator for CI/CD integration"""

    def generate(self, data: Dict[str, Any], output_file: Optional[pathlib.Path] = None) -> pathlib.Path:
        """
        Generate a JSON report
        :param data: Scan results data
        :param output_file: Optional output file path
        :return: Path to the generated report
        """
        if output_file is None:
            output_file = self.output_dir / f"report_{self.timestamp}.json"

        # 构建报告数据
        report_data = {
            "scan_info": {
                "timestamp": self.timestamp,
                "targets": data.get("targets", []),
                "scan_duration": data.get("scan_duration", "Unknown")
            },
            "summary": {
                "total_urls": len(data.get("urls", {})),
                "total_secrets": sum(len(secrets) for secrets in data.get("secrets", {}).values()),
                "total_api_endpoints": len(data.get("api_endpoints", [])),
                "total_auth_results": len(data.get("auth_results", [])),
                "total_idor_results": len(data.get("idor_results", [])),
                "total_jwt_results": len(data.get("jwt_results", []))
            },
            "results": {
                "secrets": self._process_secrets(data.get("secrets", {})),
                "api_endpoints": data.get("api_endpoints", []),
                "auth_results": data.get("auth_results", []),
                "idor_results": data.get("idor_results", []),
                "jwt_results": data.get("jwt_results", [])
            },
            "risk_assessment": {
                "risk_distribution": self._calculate_risk_distribution(data.get("secrets", {}))
            }
        }

        # 写入JSON文件
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(report_data, f, ensure_ascii=False, indent=2, default=str)

        return output_file

    def _process_secrets(self, secrets_dict: Dict) -> List[Dict]:
        """
        Process secrets data for JSON output
        :param secrets_dict: Secrets dictionary
        :return: Processed secrets list
        """
        processed_secrets = []
        for url, secrets in secrets_dict.items():
            # 检查url是否是URLNode对象或字符串
            url_str = url.url if hasattr(url, 'url') else url
            for secret in secrets:
                secret_data = {
                    "url": url_str,
                    "type": secret.get('type', 'Unknown') if isinstance(secret, dict) else secret.type,
                    "data": secret.get('data', 'Unknown') if isinstance(secret, dict) else secret.data
                }
                if hasattr(secret, 'risk') and secret.risk:
                    secret_data["risk"] = secret.risk
                elif isinstance(secret, dict) and 'risk' in secret:
                    secret_data["risk"] = secret['risk']
                processed_secrets.append(secret_data)
        return processed_secrets

    def _calculate_risk_distribution(self, secrets_dict: Dict) -> Dict[str, int]:
        """
        Calculate risk distribution
        :param secrets_dict: Secrets dictionary
        :return: Risk distribution dictionary
        """
        risk_distribution = {
            "危急": 0,
            "高危": 0,
            "中危": 0,
            "低危": 0,
            "信息": 0
        }

        for secrets in secrets_dict.values():
            for secret in secrets:
                if hasattr(secret, 'risk') and secret.risk:
                    risk_level = secret.risk.get('risk_level', '信息')
                    if risk_level in risk_distribution:
                        risk_distribution[risk_level] += 1
                elif isinstance(secret, dict) and 'risk' in secret:
                    risk_level = secret['risk'].get('risk_level', '信息')
                    if risk_level in risk_distribution:
                        risk_distribution[risk_level] += 1

        return risk_distribution


class MarkdownReportGenerator(ReportGenerator):
    """Markdown report generator for documentation and collaboration"""

    def generate(self, data: Dict[str, Any], output_file: Optional[pathlib.Path] = None) -> pathlib.Path:
        """
        Generate a Markdown report
        :param data: Scan results data
        :param output_file: Optional output file path
        :return: Path to the generated report
        """
        if output_file is None:
            output_file = self.output_dir / f"report_{self.timestamp}.md"

        # 构建报告内容
        report_content = f"""# LeakLens 扫描报告

## 扫描信息
- 扫描时间: {self.timestamp}
- 目标: {', '.join(data.get('targets', []))}
- 扫描持续时间: {data.get('scan_duration', 'Unknown')}

## 扫描摘要
- 总URL数: {len(data.get('urls', {}))}
- 总敏感信息数: {sum(len(secrets) for secrets in data.get('secrets', {}).values())}
- 总API端点数: {len(data.get('api_endpoints', []))}
- 总认证检测结果: {len(data.get('auth_results', []))}
- 总IDOR漏洞检测结果: {len(data.get('idor_results', []))}
- 总JWT认证绕过检测结果: {len(data.get('jwt_results', []))}

## 风险分布
{self._generate_risk_distribution(data.get('secrets', {}))}

## 详细结果

### 敏感信息
{self._generate_secrets_section(data.get('secrets', {}))}

### API端点
{self._generate_api_endpoints_section(data.get('api_endpoints', []))}

### 认证状态检测
{self._generate_auth_results_section(data.get('auth_results', []))}

### IDOR漏洞检测
{self._generate_idor_results_section(data.get('idor_results', []))}

### JWT认证绕过检测
{self._generate_jwt_results_section(data.get('jwt_results', []))}
"""

        # 写入Markdown文件
        with open(output_file, "w", encoding="utf-8") as f:
            f.write(report_content)

        return output_file

    def _generate_risk_distribution(self, secrets_dict: Dict) -> str:
        """
        Generate risk distribution section
        :param secrets_dict: Secrets dictionary
        :return: Risk distribution section
        """
        risk_distribution = {
            "危急": 0,
            "高危": 0,
            "中危": 0,
            "低危": 0,
            "信息": 0
        }

        for secrets in secrets_dict.values():
            for secret in secrets:
                if hasattr(secret, 'risk') and secret.risk:
                    risk_level = secret.risk.get('risk_level', '信息')
                    if risk_level in risk_distribution:
                        risk_distribution[risk_level] += 1
                elif isinstance(secret, dict) and 'risk' in secret:
                    risk_level = secret['risk'].get('risk_level', '信息')
                    if risk_level in risk_distribution:
                        risk_distribution[risk_level] += 1

        result = "| 风险等级 | 数量 |\n|---------|------|\n"
        for level, count in risk_distribution.items():
            result += f"| {level} | {count} |\n"

        return result

    def _generate_secrets_section(self, secrets_dict: Dict) -> str:
        """
        Generate secrets section
        :param secrets_dict: Secrets dictionary
        :return: Secrets section
        """
        if not secrets_dict:
            return "未发现敏感信息"

        result = "| URL | 类型 | 数据 | 风险等级 | 风险分数 |\n|-----|------|------|----------|----------|\n"
        for url, secrets in secrets_dict.items():
            # 检查url是否是URLNode对象或字符串
            url_str = url.url if hasattr(url, 'url') else url
            for secret in secrets:
                risk_level = "-"
                risk_score = "-"
                secret_type = secret.get('type', 'Unknown') if isinstance(secret, dict) else secret.type
                secret_data = secret.get('data', 'Unknown') if isinstance(secret, dict) else secret.data
                if hasattr(secret, 'risk') and secret.risk:
                    risk_level = secret.risk.get('risk_level', '-')
                    risk_score = f"{secret.risk.get('risk_score', 0):.2f}"
                elif isinstance(secret, dict) and 'risk' in secret:
                    risk_level = secret['risk'].get('risk_level', '-')
                    risk_score = f"{secret['risk'].get('risk_score', 0):.2f}"
                result += f"| {url_str} | {secret_type} | {secret_data} | {risk_level} | {risk_score} |\n"

        return result

    def _generate_api_endpoints_section(self, api_endpoints: List[Dict]) -> str:
        """
        Generate API endpoints section
        :param api_endpoints: API endpoints list
        :return: API endpoints section
        """
        if not api_endpoints:
            return "未发现API端点"

        result = "| URL | 方法 | 来源 | 参数 |\n|-----|------|------|------|\n"
        for endpoint in api_endpoints:
            params = endpoint.get('params', {})
            params_str = ', '.join([f"{k}={v}" for k, v in params.items()]) if params else "-"
            result += f"| {endpoint.get('url')} | {endpoint.get('method')} | {endpoint.get('source')} | {params_str} |\n"

        return result

    def _generate_auth_results_section(self, auth_results: List[Dict]) -> str:
        """
        Generate authentication results section
        :param auth_results: Authentication results list
        :return: Authentication results section
        """
        if not auth_results:
            return "未进行认证状态检测"

        result = "| URL | 方法 | 需要认证 | 认证类型 | 可能绕过 | 置信度 |\n|-----|------|----------|----------|----------|--------|\n"
        for result_item in auth_results:
            result += f"| {result_item.get('url')} | {result_item.get('method')} | {result_item.get('requires_auth')} | {result_item.get('auth_type')} | {result_item.get('auth_bypass_possible')} | {result_item.get('confidence', 0):.2f} |\n"

        return result

    def _generate_idor_results_section(self, idor_results: List[Dict]) -> str:
        """
        Generate IDOR results section
        :param idor_results: IDOR results list
        :return: IDOR results section
        """
        if not idor_results:
            return "未检测到IDOR漏洞"

        result = "| 原始URL | 测试URL | 原始ID | 测试ID | 存在漏洞 | 状态码 | 置信度 |\n|---------|---------|--------|--------|----------|--------|--------|\n"
        for result_item in idor_results:
            result += f"| {result_item.get('original_url')} | {result_item.get('test_url')} | {result_item.get('original_id')} | {result_item.get('test_id')} | {result_item.get('vulnerable')} | {result_item.get('status_code')} | {result_item.get('confidence', 0):.2f} |\n"

        return result

    def _generate_jwt_results_section(self, jwt_results: List[Dict]) -> str:
        """
        Generate JWT results section
        :param jwt_results: JWT results list
        :return: JWT results section
        """
        if not jwt_results:
            return "未检测到JWT认证绕过漏洞"

        result = "| 端点 | 漏洞类型 | 描述 | 严重程度 | 状态码 | 置信度 |\n|------|----------|------|----------|--------|--------|\n"
        for result_item in jwt_results:
            result += f"| {result_item.get('endpoint')} | {result_item.get('vulnerability')} | {result_item.get('description')} | {result_item.get('severity')} | {result_item.get('status_code')} | {result_item.get('confidence', 0):.2f} |\n"

        return result


class HTMLReportGenerator(ReportGenerator):
    """HTML report generator with visualization"""

    def generate(self, data: Dict[str, Any], output_file: Optional[pathlib.Path] = None) -> pathlib.Path:
        """
        Generate an HTML report
        :param data: Scan results data
        :param output_file: Optional output file path
        :return: Path to the generated report
        """
        if output_file is None:
            output_file = self.output_dir / f"report_{self.timestamp}.html"

        # 构建HTML报告
        html_content = f"""
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>LeakLens 扫描报告</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <link href="https://cdn.jsdelivr.net/npm/tailwindcss@2.2.19/dist/tailwind.min.css" rel="stylesheet">
</head>
<body class="bg-gray-50">
    <div class="container mx-auto px-4 py-8">
        <header class="mb-8">
            <h1 class="text-3xl font-bold text-gray-800">LeakLens 扫描报告</h1>
            <p class="text-gray-600 mt-2">扫描时间: {self.timestamp}</p>
            <p class="text-gray-600">目标: {', '.join(data.get('targets', []))}</p>
        </header>

        <section class="mb-8">
            <h2 class="text-2xl font-semibold text-gray-800 mb-4">扫描摘要</h2>
            <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                <div class="bg-white p-4 rounded-lg shadow">
                    <h3 class="text-lg font-medium text-gray-700">总URL数</h3>
                    <p class="text-2xl font-bold text-blue-600">{len(data.get('urls', {}))}</p>
                </div>
                <div class="bg-white p-4 rounded-lg shadow">
                    <h3 class="text-lg font-medium text-gray-700">总敏感信息数</h3>
                    <p class="text-2xl font-bold text-red-600">{sum(len(secrets) for secrets in data.get('secrets', {}).values())}</p>
                </div>
                <div class="bg-white p-4 rounded-lg shadow">
                    <h3 class="text-lg font-medium text-gray-700">总API端点数</h3>
                    <p class="text-2xl font-bold text-green-600">{len(data.get('api_endpoints', []))}</p>
                </div>
                <div class="bg-white p-4 rounded-lg shadow">
                    <h3 class="text-lg font-medium text-gray-700">总认证检测结果</h3>
                    <p class="text-2xl font-bold text-purple-600">{len(data.get('auth_results', []))}</p>
                </div>
                <div class="bg-white p-4 rounded-lg shadow">
                    <h3 class="text-lg font-medium text-gray-700">总IDOR漏洞检测结果</h3>
                    <p class="text-2xl font-bold text-orange-600">{len(data.get('idor_results', []))}</p>
                </div>
                <div class="bg-white p-4 rounded-lg shadow">
                    <h3 class="text-lg font-medium text-gray-700">总JWT认证绕过检测结果</h3>
                    <p class="text-2xl font-bold text-teal-600">{len(data.get('jwt_results', []))}</p>
                </div>
            </div>
        </section>

        <section class="mb-8">
            <h2 class="text-2xl font-semibold text-gray-800 mb-4">风险分布</h2>
            <div class="bg-white p-4 rounded-lg shadow">
                <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div>
                        <canvas id="riskBarChart"></canvas>
                    </div>
                    <div>
                        <canvas id="riskPieChart"></canvas>
                    </div>
                </div>
            </div>
        </section>

        <section class="mb-8">
            <h2 class="text-2xl font-semibold text-gray-800 mb-4">敏感信息</h2>
            <div class="bg-white p-4 rounded-lg shadow overflow-x-auto">
                {self._generate_secrets_table(data.get('secrets', {}))}
            </div>
        </section>

        <section class="mb-8">
            <h2 class="text-2xl font-semibold text-gray-800 mb-4">API端点</h2>
            <div class="bg-white p-4 rounded-lg shadow overflow-x-auto">
                {self._generate_api_endpoints_table(data.get('api_endpoints', []))}
            </div>
        </section>

        <section class="mb-8">
            <h2 class="text-2xl font-semibold text-gray-800 mb-4">认证状态检测</h2>
            <div class="bg-white p-4 rounded-lg shadow overflow-x-auto">
                {self._generate_auth_results_table(data.get('auth_results', []))}
            </div>
        </section>

        <section class="mb-8">
            <h2 class="text-2xl font-semibold text-gray-800 mb-4">IDOR漏洞检测</h2>
            <div class="bg-white p-4 rounded-lg shadow overflow-x-auto">
                {self._generate_idor_results_table(data.get('idor_results', []))}
            </div>
        </section>

        <section class="mb-8">
            <h2 class="text-2xl font-semibold text-gray-800 mb-4">JWT认证绕过检测</h2>
            <div class="bg-white p-4 rounded-lg shadow overflow-x-auto">
                {self._generate_jwt_results_table(data.get('jwt_results', []))}
            </div>
        </section>
    </div>

    <script>
        // 风险分布数据
        const riskData = {{
            labels: ['危急', '高危', '中危', '低危', '信息'],
            datasets: [{{
                label: '风险分布',
                data: {self._get_risk_data(data.get('secrets', {}))},
                backgroundColor: [
                    'rgba(255, 99, 132, 0.6)',
                    'rgba(255, 159, 64, 0.6)',
                    'rgba(255, 205, 86, 0.6)',
                    'rgba(75, 192, 192, 0.6)',
                    'rgba(54, 162, 235, 0.6)'
                ],
                borderColor: [
                    'rgba(255, 99, 132, 1)',
                    'rgba(255, 159, 64, 1)',
                    'rgba(255, 205, 86, 1)',
                    'rgba(75, 192, 192, 1)',
                    'rgba(54, 162, 235, 1)'
                ],
                borderWidth: 1
            }}]
        }};

        // 柱状图
        const barCtx = document.getElementById('riskBarChart').getContext('2d');
        new Chart(barCtx, {{
            type: 'bar',
            data: riskData,
            options: {{
                responsive: true,
                scales: {{
                    y: {{
                        beginAtZero: true,
                        ticks: {{
                            precision: 0
                        }}
                    }}
                }}
            }}
        }});

        // 饼图
        const pieCtx = document.getElementById('riskPieChart').getContext('2d');
        new Chart(pieCtx, {{
            type: 'pie',
            data: riskData,
            options: {{
                responsive: true,
                plugins: {{
                    legend: {{
                        position: 'bottom'
                    }}
                }}
            }}
        }});
    </script>
</body>
</html>
        """

        # 写入HTML文件
        with open(output_file, "w", encoding="utf-8") as f:
            f.write(html_content)

        return output_file

    def _get_risk_data(self, secrets_dict: Dict) -> List[int]:
        """
        Get risk distribution data for charts
        :param secrets_dict: Secrets dictionary
        :return: Risk distribution data list
        """
        risk_distribution = {
            "危急": 0,
            "高危": 0,
            "中危": 0,
            "低危": 0,
            "信息": 0
        }

        for secrets in secrets_dict.values():
            for secret in secrets:
                if hasattr(secret, 'risk') and secret.risk:
                    risk_level = secret.risk.get('risk_level', '信息')
                    if risk_level in risk_distribution:
                        risk_distribution[risk_level] += 1
                elif isinstance(secret, dict) and 'risk' in secret:
                    risk_level = secret['risk'].get('risk_level', '信息')
                    if risk_level in risk_distribution:
                        risk_distribution[risk_level] += 1

        return [risk_distribution["危急"], risk_distribution["高危"], risk_distribution["中危"], risk_distribution["低危"], risk_distribution["信息"]]

    def _generate_secrets_table(self, secrets_dict: Dict) -> str:
        """
        Generate secrets table
        :param secrets_dict: Secrets dictionary
        :return: Secrets table HTML
        """
        if not secrets_dict:
            return "<p class='text-gray-600'>未发现敏感信息</p>"

        table_html = """
        <table class="min-w-full divide-y divide-gray-200">
            <thead>
                <tr>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">URL</th>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">类型</th>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">数据</th>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">风险等级</th>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">风险分数</th>
                </tr>
            </thead>
            <tbody class="bg-white divide-y divide-gray-200">
        """

        for url, secrets in secrets_dict.items():
            # 检查url是否是URLNode对象或字符串
            url_str = url.url if hasattr(url, 'url') else url
            for secret in secrets:
                risk_level = "-"
                risk_score = "-"
                risk_class = ""
                secret_type = secret.get('type', 'Unknown') if isinstance(secret, dict) else secret.type
                secret_data = secret.get('data', 'Unknown') if isinstance(secret, dict) else secret.data
                if hasattr(secret, 'risk') and secret.risk:
                    risk_level = secret.risk.get('risk_level', '-')
                    risk_score = f"{secret.risk.get('risk_score', 0):.2f}"
                    # 根据风险等级设置不同的颜色
                    if risk_level == "危急":
                        risk_class = "bg-red-100 text-red-800"
                    elif risk_level == "高危":
                        risk_class = "bg-orange-100 text-orange-800"
                    elif risk_level == "中危":
                        risk_class = "bg-yellow-100 text-yellow-800"
                    elif risk_level == "低危":
                        risk_class = "bg-green-100 text-green-800"
                    else:
                        risk_class = "bg-blue-100 text-blue-800"
                elif isinstance(secret, dict) and 'risk' in secret:
                    risk_level = secret['risk'].get('risk_level', '-')
                    risk_score = f"{secret['risk'].get('risk_score', 0):.2f}"
                    # 根据风险等级设置不同的颜色
                    if risk_level == "危急":
                        risk_class = "bg-red-100 text-red-800"
                    elif risk_level == "高危":
                        risk_class = "bg-orange-100 text-orange-800"
                    elif risk_level == "中危":
                        risk_class = "bg-yellow-100 text-yellow-800"
                    elif risk_level == "低危":
                        risk_class = "bg-green-100 text-green-800"
                    else:
                        risk_class = "bg-blue-100 text-blue-800"

                table_html += f"""
                <tr>
                    <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{url_str}</td>
                    <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{secret_type}</td>
                    <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{secret_data}</td>
                    <td class="px-6 py-4 whitespace-nowrap text-sm">
                        <span class="px-2 inline-flex text-xs leading-5 font-semibold rounded-full {risk_class}">
                            {risk_level}
                        </span>
                    </td>
                    <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{risk_score}</td>
                </tr>
                """

        table_html += """
            </tbody>
        </table>
        """

        return table_html

    def _generate_api_endpoints_table(self, api_endpoints: List[Dict]) -> str:
        """
        Generate API endpoints table
        :param api_endpoints: API endpoints list
        :return: API endpoints table HTML
        """
        if not api_endpoints:
            return "<p class='text-gray-600'>未发现API端点</p>"

        table_html = """
        <table class="min-w-full divide-y divide-gray-200">
            <thead>
                <tr>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">URL</th>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">方法</th>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">来源</th>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">参数</th>
                </tr>
            </thead>
            <tbody class="bg-white divide-y divide-gray-200">
        """

        for endpoint in api_endpoints:
            params = endpoint.get('params', {})
            params_str = ', '.join([f"{k}={v}" for k, v in params.items()]) if params else "-"

            table_html += f"""
            <tr>
                <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{endpoint.get('url')}</td>
                <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{endpoint.get('method')}</td>
                <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{endpoint.get('source')}</td>
                <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{params_str}</td>
            </tr>
            """

        table_html += """
            </tbody>
        </table>
        """

        return table_html

    def _generate_auth_results_table(self, auth_results: List[Dict]) -> str:
        """
        Generate authentication results table
        :param auth_results: Authentication results list
        :return: Authentication results table HTML
        """
        if not auth_results:
            return "<p class='text-gray-600'>未进行认证状态检测</p>"

        table_html = """
        <table class="min-w-full divide-y divide-gray-200">
            <thead>
                <tr>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">URL</th>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">方法</th>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">需要认证</th>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">认证类型</th>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">可能绕过</th>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">置信度</th>
                </tr>
            </thead>
            <tbody class="bg-white divide-y divide-gray-200">
        """

        for result_item in auth_results:
            table_html += f"""
            <tr>
                <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{result_item.get('url')}</td>
                <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{result_item.get('method')}</td>
                <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{result_item.get('requires_auth')}</td>
                <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{result_item.get('auth_type')}</td>
                <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{result_item.get('auth_bypass_possible')}</td>
                <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{result_item.get('confidence', 0):.2f}</td>
            </tr>
            """

        table_html += """
            </tbody>
        </table>
        """

        return table_html

    def _generate_idor_results_table(self, idor_results: List[Dict]) -> str:
        """
        Generate IDOR results table
        :param idor_results: IDOR results list
        :return: IDOR results table HTML
        """
        if not idor_results:
            return "<p class='text-gray-600'>未检测到IDOR漏洞</p>"

        table_html = """
        <table class="min-w-full divide-y divide-gray-200">
            <thead>
                <tr>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">原始URL</th>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">测试URL</th>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">原始ID</th>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">测试ID</th>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">存在漏洞</th>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">状态码</th>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">置信度</th>
                </tr>
            </thead>
            <tbody class="bg-white divide-y divide-gray-200">
        """

        for result_item in idor_results:
            vulnerable_class = "bg-green-100 text-green-800" if not result_item.get('vulnerable') else "bg-red-100 text-red-800"
            vulnerable_text = "否" if not result_item.get('vulnerable') else "是"

            table_html += f"""
            <tr>
                <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{result_item.get('original_url')}</td>
                <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{result_item.get('test_url')}</td>
                <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{result_item.get('original_id')}</td>
                <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{result_item.get('test_id')}</td>
                <td class="px-6 py-4 whitespace-nowrap text-sm">
                    <span class="px-2 inline-flex text-xs leading-5 font-semibold rounded-full {vulnerable_class}">
                        {vulnerable_text}
                    </span>
                </td>
                <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{result_item.get('status_code')}</td>
                <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{result_item.get('confidence', 0):.2f}</td>
            </tr>
            """

        table_html += """
            </tbody>
        </table>
        """

        return table_html

    def _generate_jwt_results_table(self, jwt_results: List[Dict]) -> str:
        """
        Generate JWT results table
        :param jwt_results: JWT results list
        :return: JWT results table HTML
        """
        if not jwt_results:
            return "<p class='text-gray-600'>未检测到JWT认证绕过漏洞</p>"

        table_html = """
        <table class="min-w-full divide-y divide-gray-200">
            <thead>
                <tr>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">端点</th>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">漏洞类型</th>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">描述</th>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">严重程度</th>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">状态码</th>
                    <th class="px-6 py-3 bg-gray-50 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">置信度</th>
                </tr>
            </thead>
            <tbody class="bg-white divide-y divide-gray-200">
        """

        for result_item in jwt_results:
            severity_class = ""
            if result_item.get('severity') == "高":
                severity_class = "bg-red-100 text-red-800"
            elif result_item.get('severity') == "中":
                severity_class = "bg-yellow-100 text-yellow-800"
            else:
                severity_class = "bg-green-100 text-green-800"

            table_html += f"""
            <tr>
                <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{result_item.get('endpoint')}</td>
                <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{result_item.get('vulnerability')}</td>
                <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{result_item.get('description')}</td>
                <td class="px-6 py-4 whitespace-nowrap text-sm">
                    <span class="px-2 inline-flex text-xs leading-5 font-semibold rounded-full {severity_class}">
                        {result_item.get('severity')}
                    </span>
                </td>
                <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{result_item.get('status_code')}</td>
                <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900">{result_item.get('confidence', 0):.2f}</td>
            </tr>
            """

        table_html += """
            </tbody>
        </table>
        """

        return table_html


class ReportGeneratorFactory:
    """Factory for creating report generators"""

    @staticmethod
    def create_generator(format_type: str, output_dir: pathlib.Path) -> ReportGenerator:
        """
        Create a report generator based on format type
        :param format_type: Report format type (html, json, markdown)
        :param output_dir: Output directory for reports
        :return: Report generator instance
        """
        if format_type.lower() == "html":
            return HTMLReportGenerator(output_dir)
        elif format_type.lower() == "json":
            return JSONReportGenerator(output_dir)
        elif format_type.lower() == "markdown":
            return MarkdownReportGenerator(output_dir)
        else:
            raise ValueError(f"Unsupported report format: {format_type}")
