"""风险分级模块"""

import re
import entropy
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass


@dataclass
class RiskLevel:
    """风险等级定义"""
    name: str
    threshold: float
    description: str
    response_time: str
    priority: str


class RiskAssessor:
    """风险分级评估器"""
    
    def __init__(self):
        # 风险等级定义
        self.risk_levels = [
            RiskLevel("危急", 0.85, "需要立即响应的严重安全问题", "立即", "最高"),
            RiskLevel("高危", 0.70, "严重的安全问题，需要尽快修复", "24小时内", "高"),
            RiskLevel("中危", 0.50, "中等安全问题，需要在合理时间内修复", "1周内", "中"),
            RiskLevel("低危", 0.30, "轻微安全问题，建议修复", "30天内", "低"),
            RiskLevel("信息", 0.00, "仅为信息，无需修复", "无", "无")
        ]
        
        # 维度权重
        self.weights = {
            "sensitivity": 0.30,    # 信息敏感度
            "exposure": 0.20,       # 暴露范围
            "exploitability": 0.20,  # 利用难易度
            "impact": 0.15,         # 影响后果
            "correlation": 0.10,    # 关联风险
            "dynamic": 0.05         # 动态因子
        }
        
        # 测试数据黑名单
        self.test_data_blacklist = [
            "test", "example", "demo", "sample", "fake", "dummy", "placeholder",
            "test.com", "example.com", "demo.com", "localhost", "127.0.0.1"
        ]
        
        # 信息敏感度等级
        self.sensitivity_levels = {
            "L0": {"description": "公开信息", "score": 0.1},
            "L1": {"description": "内部信息", "score": 0.3},
            "L2": {"description": "敏感信息", "score": 0.5},
            "L3": {"description": "机密信息", "score": 0.7},
            "L4": {"description": "高度机密信息", "score": 0.9}
        }
    
    def assess_risk(self, finding: Dict) -> Dict:
        """评估单个发现的风险等级"""
        # 第一步：输入层
        context = finding.get("context", {})
        
        # 第二步：维度评分
        sensitivity_score = self._score_sensitivity(finding)
        exposure_score = self._score_exposure(finding, context)
        exploitability_score = self._score_exploitability(finding, context)
        impact_score = self._score_impact(finding)
        correlation_score = self._score_correlation(finding, context)
        dynamic_score = self._score_dynamic(finding, context)
        
        # 第三步：测试数据惩罚
        penalty = self._calculate_test_data_penalty(finding, context)
        
        # 第四步：加权融合
        total_score = (
            sensitivity_score * self.weights["sensitivity"] +
            exposure_score * self.weights["exposure"] +
            exploitability_score * self.weights["exploitability"] +
            impact_score * self.weights["impact"] +
            correlation_score * self.weights["correlation"] +
            dynamic_score * self.weights["dynamic"]
        )
        
        final_score = total_score * penalty
        
        # 第五步：等级映射
        risk_level = self._map_score_to_level(final_score)
        
        return {
            "risk_score": final_score,
            "risk_level": risk_level.name,
            "risk_description": risk_level.description,
            "response_time": risk_level.response_time,
            "priority": risk_level.priority,
            "details": {
                "sensitivity_score": sensitivity_score,
                "exposure_score": exposure_score,
                "exploitability_score": exploitability_score,
                "impact_score": impact_score,
                "correlation_score": correlation_score,
                "dynamic_score": dynamic_score,
                "penalty": penalty,
                "weighted_score": total_score
            }
        }
    
    def batch_assess_risk(self, findings: List[Dict]) -> List[Dict]:
        """批量评估多个发现的风险等级"""
        results = []
        for finding in findings:
            risk_result = self.assess_risk(finding)
            finding["risk"] = risk_result
            results.append(finding)
        return results
    
    def _score_sensitivity(self, finding: Dict) -> float:
        """评估信息敏感度"""
        secret_type = finding.get("type", "")
        data = finding.get("data", "")
        
        # 根据不同类型的敏感信息进行评分
        sensitivity_mapping = {
            "身份证号": "L4",
            "手机号": "L3",
            "邮箱": "L2",
            "密码": "L4",
            "API密钥": "L3",
            "访问令牌": "L3",
            "数据库连接字符串": "L4",
            "配置文件": "L2",
            "日志文件": "L1",
            "源代码": "L2"
        }
        
        level = sensitivity_mapping.get(secret_type, "L0")
        return self.sensitivity_levels[level]["score"]
    
    def _score_exposure(self, finding: Dict, context: Dict) -> float:
        """评估暴露范围"""
        url = context.get("url", "")
        page_type = context.get("page_type", "")
        
        # 基于页面类型和URL路径评估暴露范围
        exposure_score = 0.1
        
        # 公共页面暴露范围更高
        if page_type in ["public", "index", "home"]:
            exposure_score += 0.3
        
        # 深层路径暴露范围较低
        path_depth = len(url.split("/"))
        if path_depth <= 3:
            exposure_score += 0.2
        elif path_depth <= 5:
            exposure_score += 0.1
        
        return min(exposure_score, 1.0)
    
    def _score_exploitability(self, finding: Dict, context: Dict) -> float:
        """评估利用难易度"""
        data = finding.get("data", "")
        requires_auth = context.get("requires_auth", False)
        
        # 计算熵值
        data_entropy = entropy.shannon_entropy(data)
        
        exploitability_score = 0.1
        
        # 不需要认证的更易利用
        if not requires_auth:
            exploitability_score += 0.3
        
        # 熵值高的更易利用（如随机生成的密钥）
        if data_entropy > 3:
            exploitability_score += 0.2
        elif data_entropy > 2:
            exploitability_score += 0.1
        
        return min(exploitability_score, 1.0)
    
    def _score_impact(self, finding: Dict) -> float:
        """评估影响后果"""
        secret_type = finding.get("type", "")
        
        # 基于信息类型评估影响后果
        impact_mapping = {
            "身份证号": 0.9,  # 法律风险高
            "手机号": 0.7,   # 隐私风险
            "邮箱": 0.5,     # 垃圾邮件风险
            "密码": 0.8,     # 账户被盗风险
            "API密钥": 0.7,   # 服务滥用风险
            "访问令牌": 0.8,   # 权限提升风险
            "数据库连接字符串": 0.9,  # 数据泄露风险
            "配置文件": 0.6,   # 信息泄露风险
            "日志文件": 0.5,   # 信息泄露风险
            "源代码": 0.7     # 代码泄露风险
        }
        
        return impact_mapping.get(secret_type, 0.1)
    
    def _score_correlation(self, finding: Dict, context: Dict) -> float:
        """评估关联风险"""
        secret_type = finding.get("type", "")
        url = context.get("url", "")
        
        correlation_score = 0.1
        
        # 特定类型的信息在特定环境中关联风险更高
        if secret_type == "API密钥" and "api" in url.lower():
            correlation_score += 0.3
        elif secret_type == "数据库连接字符串" and "database" in url.lower():
            correlation_score += 0.3
        elif secret_type == "密码" and "login" in url.lower():
            correlation_score += 0.2
        
        return min(correlation_score, 1.0)
    
    def _score_dynamic(self, finding: Dict, context: Dict) -> float:
        """评估动态因子"""
        environment = context.get("environment", "production")
        
        dynamic_score = 0.1
        
        # 生产环境风险更高
        if environment == "production":
            dynamic_score += 0.2
        elif environment == "staging":
            dynamic_score += 0.1
        
        return min(dynamic_score, 1.0)
    
    def _calculate_test_data_penalty(self, finding: Dict, context: Dict) -> float:
        """计算测试数据惩罚系数"""
        data = finding.get("data", "").lower()
        url = context.get("url", "").lower()
        page_content = context.get("page_content", "").lower()
        
        penalty = 1.0
        
        # 检查是否包含测试数据关键词
        for test_keyword in self.test_data_blacklist:
            if test_keyword in data or test_keyword in url or test_keyword in page_content:
                penalty *= 0.5
                break
        
        # 检查熵值是否过低（可能是测试数据）
        data_entropy = entropy.shannon_entropy(data)
        if data_entropy < 1:
            penalty *= 0.5
        
        # 检查是否在文档页面
        if any(keyword in url for keyword in ["docs", "documentation", "help", "guide"]):
            penalty *= 0.6
        
        # 最低惩罚到20%
        return max(penalty, 0.2)
    
    def _map_score_to_level(self, score: float) -> RiskLevel:
        """将分数映射到风险等级"""
        for level in sorted(self.risk_levels, key=lambda x: x.threshold, reverse=True):
            if score >= level.threshold:
                return level
        return self.risk_levels[-1]  # 默认返回最低等级