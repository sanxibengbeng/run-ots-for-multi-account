# 使用说明
## 说明
1. 该工具基于开源项目prowler抽取部分重要检查项目而来，并且增加了在AWS 集中账号，跨账号运行的角色配置说明
2. 源项目参考：https://github.com/prowler-cloud/prowler 本工具依赖  prowler-2 分支
3. ots脚本原始项目说明参考：

## 当前账号运行脚本
1. 启动机器 - m8g.xlarge - Amazon Linux系统；【默认已经 aws cli v2命令】
1. 给机器绑定角色， 角色要有三个权限：
    a. 自定义权限 - 参考policies/source-account-ots-policy.json （sts:AssumeRole部分是为了跨账号,S3部分是为了上传体检脚本， 需要和run-ots.sh 里面 aws s3 copy 命令里面的bucket一致）
    b. AWS 托管权限：SecurityAudit  ViewOnlyAccess
1. 将simple-run 文件夹 上传到机器上
1. 进入simple-run 文件夹 脚本执行 , 也可以crontab配置成定时任务运行
```nohup bash run-ots.sh > nohup.out 2>1&```
1. 一般根据账号资源量差异运行时间不等，可能要跑数小时
1. 结果在smbsecassessment/out 目录下会有一个以账号id 时间为名的html文件 就是汇总报告

## 在一个账号里面集中运行其他账号的安全体检
1. 参考policies里面的策略 - 创建iam role 可以统一命名为：ots-external-trust-role 
    a. target-account-ots-policy.json 角色需要附加的权限
    b. target-account-role-trust.json 角色的信任关系，要允许第一步建立的统管账号的角色assume role, 可以增加ip或其他condition限定
2. 命令改造，在run-ots.sh 里面找到 prowler 执行命令，通过增加如下参数，可以跨账号运行检查
    ``` ./prowler -R arn:aws:iam::xxxxxx419xxx:role/ots-external-trust-role -A xxx826xxxxx ``` 

## 自定义检查项目
1. 参考 smbsecassessment/checks 目录，或者prowler/checks 目录自定义体检项目

