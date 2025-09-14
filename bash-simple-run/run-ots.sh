#!/bin/bash

# 启用debug模式
DEBUG=${DEBUG:-false}
if [ "$DEBUG" = "true" ]; then
    set -x
fi
Region="us-east-1"

# 日志函数
log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1: $2"
}

# 错误处理函数
handle_error() {
    log "ERROR" "脚本在第 $1 行失败，退出码: $2"
    log "ERROR" "当前目录: $(pwd)"
    log "ERROR" "最后执行的命令: $BASH_COMMAND"
    exit $2
}

# 重试函数
retry() {
    local max_attempts=$1
    local delay=$2
    shift 2
    local attempt=1
    
    while [ $attempt -le $max_attempts ]; do
        if "$@"; then
            return 0
        fi
        log "WARN" "命令失败 (尝试 $attempt/$max_attempts): $*"
        if [ $attempt -lt $max_attempts ]; then
            sleep $delay
        fi
        ((attempt++))
    done
    
    log "ERROR" "命令重试 $max_attempts 次后仍失败: $*"
    return 1
}

# 检查必需工具函数
check_tool() {
    if ! command -v "$1" &> /dev/null; then
        log "ERROR" "$1 未安装"
        return 1
    fi
    log "INFO" "$1 已安装"
}

# 清理函数
cleanup() {
    log "INFO" "执行清理操作"
}

# 主运行函数
run_security_assessment() {
    log "INFO" "开始安全评估流程"
    
    log "INFO" "更新系统包"
    retry 3 5 sudo yum -y update
    
    log "INFO" "切换到用户目录"

    log "INFO" "验证工具安装"
    for tool in git python3 curl unzip; do
        if ! check_tool "$tool"; then
            log "ERROR" "$tool 仍然不可用，尝试重新安装"
            retry 2 3 sudo yum -y install "$tool"
            check_tool "$tool" || exit 1
        fi
    done
    
    # 特殊验证pip3
    if ! check_tool "pip3"; then
        log "ERROR" "pip3 仍然不可用，尝试重新安装"
        retry 2 3 sudo yum -y install python3-pip
        check_tool "pip3" || exit 1
    fi
    
    log "INFO" "所有依赖工具已就绪"

    log "INFO" "安装detect-secrets"
    if ! pip3 show detect-secrets &> /dev/null; then
        retry 3 5 pip3 install "git+https://github.com/ibm/detect-secrets.git@master#egg=detect-secrets"
    else
        log "INFO" "detect-secrets 已安装，跳过"
    fi
    sudo ln -sf /usr/local/bin/detect-secrets /usr/bin/ 2>/dev/null || true

    aws configure set default.region ${Region}
    
    log "INFO" "克隆安全评估工具"
    if [ ! -d "prowler" ]; then
        retry 3 5 git clone --branch prowler-2 --depth 1 https://github.com/prowler-cloud/prowler
    else
        log "INFO" "prowler 目录已存在，跳过克隆"
    fi
    
    log "INFO" "配置prowler"
    cp smbsecassessment/smbchecklist prowler/ 2>/dev/null || log "WARN" "smbchecklist 复制失败"
    cp smbsecassessment/customized-checks/check_* prowler/checks/ 2>/dev/null || log "WARN" "自定义检查复制失败"
    
    log "INFO" "运行prowler安全检查"
    cd prowler
    # 清理之前的输出
    rm -rf prowler-output* 2>/dev/null || true
    ./prowler -C smbchecklist -M json,html -F prowler-output
    
    log "INFO" "运行SMB安全评估"
    cd ../smbsecassessment/
    mkdir -p output
    # 清理之前的输出
    rm -rf output/* 2>/dev/null || true

    python3 simple_pdf.py

    # 结果文件copy到S3 方便查看
    aws s3 cp --recursive output s3://my-ots-bucket-xxxx/ots-result/$(date '+%Y-%m-%d')
    
    log "INFO" "安全评估完成"
}

# 检查依赖工具
log "INFO" "检查依赖工具"
missing_tools=()

for tool in git python3 curl unzip; do
    if ! check_tool "$tool"; then
        missing_tools+=("$tool")
    fi
done

# 特殊处理pip3
if ! check_tool "pip3"; then
    missing_tools+=("python3-pip")
fi

if [ ${#missing_tools[@]} -ne 0 ]; then
    log "INFO" "缺少以下工具: ${missing_tools[*]}"
    log "INFO" "正在安装..."
    retry 3 5 sudo yum -y install "${missing_tools[@]}"
fi

# 执行主函数
run_security_assessment