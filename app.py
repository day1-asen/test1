from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
import os
import sys
import json
from pathlib import Path

# 添加src目录到Python路径
sys.path.insert(0, str(Path(__file__).parent / 'src'))

from leaklens.facade import CrawlerFacade, FileScannerFacade
from leaklens.config import settings

app = Flask(__name__)
CORS(app)

# 全局变量存储扫描结果和扫描状态
scan_results = {}
scan_status = {}  # 存储扫描状态，包括进度和是否终止

@app.route('/')
def index():
    """首页"""
    return render_template('index.html')

@app.route('/api/scan', methods=['POST'])
def scan():
    """执行扫描"""
    try:
        data = request.json
        url = data.get('url')
        if not url:
            return jsonify({'error': 'URL is required'}), 400
        
        # 准备扫描参数
        custom_settings = {
            'url': url,
            'max_depth': data.get('max_depth', 1),
            'max_page': data.get('max_page', 100000),
            'follow_redirects': data.get('follow_redirects', False),
            'hide_regex': data.get('hide_regex', False),
            'detail': data.get('detail', True),
            'validate': data.get('validate', False),
            'api_detection': data.get('api_detection', True),
            'auth_detection': data.get('auth_detection', False),
            'idor_detection': data.get('idor_detection', False),
            'jwt_detection': data.get('jwt_detection', False),
            'auth_token': data.get('auth_token', None)
        }
        
        # 生成结果ID
        import uuid
        result_id = str(uuid.uuid4())
        
        # 执行扫描
        class PrintCollector:
            def __init__(self):
                self.output = []
            def __call__(self, text, *args, **kwargs):
                self.output.append(text)
        
        print_collector = PrintCollector()
        
        # 初始化扫描状态
        scan_status[result_id] = {
            'progress': 0,
            'stopped': False
        }
        
        # 为当前线程创建事件循环
        import asyncio
        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
        
        # 定义更新进度的函数
        def update_progress(progress):
            if result_id in scan_status:
                scan_status[result_id]['progress'] = progress
        
        # 传递更新进度的函数给facade
        facade = CrawlerFacade(settings, custom_settings, print_func=print_collector)
        
        # 模拟进度更新
        import threading
        def simulate_progress(scan_id):
            progress = 0
            # 初始阶段：设置为0%
            try:
                if scan_id in scan_status:
                    scan_status[scan_id]['progress'] = 0
                    print(f"初始化扫描 {scan_id} 进度: 0%")
            except Exception as e:
                print(f"初始化进度时出错: {e}")
            
            # 扫描进行中：慢慢增加进度
            while progress < 90:
                # 检查扫描是否被终止
                try:
                    if scan_id in scan_status:
                        stopped = scan_status[scan_id].get('stopped', False)
                        if stopped:
                            print(f"扫描 {scan_id} 已终止，停止进度更新")
                            break
                    else:
                        print(f"扫描 {scan_id} 不在scan_status中")
                        break
                except Exception as e:
                    print(f"检查停止状态时出错: {e}")
                
                progress += 5
                try:
                    if scan_id in scan_status:
                        scan_status[scan_id]['progress'] = progress
                        print(f"更新扫描 {scan_id} 进度: {progress}%")
                except Exception as e:
                    print(f"更新进度时出错: {e}")
                
                import time
                time.sleep(1)
            
            # 确保进度不超过90%
            try:
                if scan_id in scan_status:
                    scan_status[scan_id]['progress'] = 90
                    print(f"扫描 {scan_id} 进入完成阶段，进度保持在90%")
            except Exception as e:
                print(f"设置进度为90%时出错: {e}")
            
            # 等待扫描完成
            while True:
                # 检查扫描是否被终止
                try:
                    if scan_id in scan_status:
                        stopped = scan_status[scan_id].get('stopped', False)
                        if stopped:
                            print(f"扫描 {scan_id} 已终止，停止进度更新")
                            break
                        # 检查扫描是否已完成（通过检查是否存在于scan_results中）
                        if scan_id in scan_results:
                            print(f"扫描 {scan_id} 已完成，设置进度为100%")
                            scan_status[scan_id]['progress'] = 100
                            break
                    else:
                        print(f"扫描 {scan_id} 不在scan_status中")
                        break
                except Exception as e:
                    print(f"检查扫描状态时出错: {e}")
                
                import time
                time.sleep(0.5)
        
        # 启动进度模拟线程
        progress_thread = threading.Thread(target=simulate_progress, args=(result_id,))
        progress_thread.daemon = True
        progress_thread.start()
        
        # 将扫描操作放在一个单独的线程中执行
        def run_scan():
            try:
                # 执行扫描
                import time
                import threading
                
                # 设置扫描超时时间（60秒）
                scan_timeout = 60
                
                # 定义扫描函数
                def execute_scan():
                    try:
                        facade.start()
                    except Exception as e:
                        print(f"扫描执行出错: {e}")
                
                # 启动扫描线程
                scan_thread = threading.Thread(target=execute_scan)
                scan_thread.daemon = True
                scan_thread.start()
                
                # 等待扫描完成或超时
                scan_thread.join(timeout=scan_timeout)
                
                # 检查扫描是否超时
                if scan_thread.is_alive():
                    print("扫描超时")
                    # 标记扫描为停止
                    if result_id in scan_status:
                        scan_status[result_id]['stopped'] = True
                    # 构建超时结果
                    result = {
                        'output': print_collector.output + [f"扫描超时: 超过{scan_timeout}秒未完成"],
                        'error': "扫描超时"
                    }
                    scan_results[result_id] = result
                    return
                
                # 检查扫描是否被终止
                if result_id in scan_status and scan_status[result_id].get('stopped', False):
                    print("扫描被终止")
                    return
                
                # 收集结果
                # 转换对象为可序列化格式
                def serialize_data(data):
                    if isinstance(data, dict):
                        # 确保键是字符串类型
                        serialized = {}
                        for k, v in data.items():
                            # 如果键不是基本类型，转换为字符串
                            key = str(k) if not isinstance(k, (str, int, float, bool, type(None))) else k
                            serialized[key] = serialize_data(v)
                        return serialized
                    elif hasattr(data, '__dict__'):
                        serialized = {}
                        for key, value in data.__dict__.items():
                            if key.startswith('_'):
                                continue
                            serialized[key] = serialize_data(value)
                        return serialized
                    elif isinstance(data, (list, tuple)):
                        return [serialize_data(item) for item in data]
                    elif isinstance(data, set):
                        # 将集合转换为列表
                        return [serialize_data(item) for item in data]
                    else:
                        return data
                
                # 构建结果
                result = {
                    'output': print_collector.output,
                    'urls': serialize_data(dict(facade.crawler.url_dict)),
                    'secrets': serialize_data(dict(facade.crawler.url_secrets)),
                    'js': serialize_data(dict(facade.crawler.js_dict)),
                    'api_endpoints': serialize_data(facade.crawler.api_endpoints),
                    'auth_results': serialize_data(facade.crawler.auth_results if hasattr(facade.crawler, 'auth_results') else []),
                    'idor_results': serialize_data(facade.crawler.idor_results if hasattr(facade.crawler, 'idor_results') else []),
                    'jwt_results': serialize_data(facade.crawler.jwt_results if hasattr(facade.crawler, 'jwt_results') else []),
                    'found_urls': list(facade.crawler.found_urls)
                }
                
                # 再次检查扫描是否被终止
                if result_id in scan_status and scan_status[result_id].get('stopped', False):
                    print("扫描被终止")
                    return
                
                scan_results[result_id] = result
            except Exception as e:
                if result_id in scan_status:
                    scan_status[result_id]['stopped'] = True
                print(f"扫描出错: {e}")
                # 构建错误结果
                result = {
                    'output': print_collector.output,
                    'error': str(e)
                }
                scan_results[result_id] = result
        
        # 启动扫描线程
        scan_thread = threading.Thread(target=run_scan)
        scan_thread.daemon = False
        scan_thread.start()
        
        # 立即返回响应给前端
        return jsonify({'result_id': result_id, 'message': 'Scan started'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/result/<result_id>', methods=['GET'])
def get_result(result_id):
    """获取扫描结果"""
    if result_id in scan_results:
        import json
        from flask import Response
        
        # 序列化函数
        def serialize_data(data):
            if isinstance(data, dict):
                # 确保键是字符串类型
                serialized = {}
                for k, v in data.items():
                    # 如果键不是基本类型，转换为字符串
                    key = str(k) if not isinstance(k, (str, int, float, bool, type(None))) else k
                    serialized[key] = serialize_data(v)
                return serialized
            elif hasattr(data, '__dict__'):
                serialized = {}
                for key, value in data.__dict__.items():
                    if key.startswith('_'):
                        continue
                    serialized[key] = serialize_data(value)
                return serialized
            elif isinstance(data, (list, tuple)):
                return [serialize_data(item) for item in data]
            elif isinstance(data, set):
                # 将集合转换为列表
                return [serialize_data(item) for item in data]
            else:
                return data
        
        # 构建响应
        serialized_result = serialize_data(scan_results[result_id])
        json_data = json.dumps(serialized_result, sort_keys=False)
        return Response(json_data, mimetype='application/json')
    else:
        # 检查扫描是否被终止
        if result_id in scan_status and scan_status[result_id].get('stopped', False):
            from flask import Response
            import json
            return Response(json.dumps({'error': 'Scan stopped by user'}), status=400, mimetype='application/json')
        else:
            from flask import Response
            import json
            return Response(json.dumps({'error': 'Result not found'}), status=404, mimetype='application/json')

@app.route('/api/progress/<result_id>', methods=['GET'])
def get_progress(result_id):
    """获取扫描进度"""
    if result_id in scan_status:
        return jsonify({
            'progress': scan_status[result_id].get('progress', 0),
            'stopped': scan_status[result_id].get('stopped', False)
        })
    else:
        return jsonify({'error': 'Scan not found'}), 404

@app.route('/api/stop/<result_id>', methods=['POST'])
def stop_scan(result_id):
    """终止扫描"""
    if result_id in scan_status:
        scan_status[result_id]['stopped'] = True
        return jsonify({'success': True, 'message': 'Scan stopped'})
    else:
        return jsonify({'success': False, 'error': 'Scan not found'}), 404

if __name__ == '__main__':
    # 创建templates目录
    templates_dir = Path(__file__).parent / 'templates'
    templates_dir.mkdir(exist_ok=True)
    
    # 创建静态文件目录
    static_dir = Path(__file__).parent / 'static'
    static_dir.mkdir(exist_ok=True)
    
    app.run(debug=False, host='0.0.0.0', port=5000)
