# -*- coding: utf-8 -*-
import io, sys

def apply(path, pairs):
    with io.open(path, encoding='utf-8') as f:
        s = f.read()
    fail = []
    for old, new in pairs:
        c = s.count(old)
        if c != 1:
            fail.append((c, old[:60]))
            continue
        s = s.replace(old, new, 1)
    if fail:
        print('FAIL in', path)
        for c, o in fail:
            print('  count=%d  old=%r' % (c, o))
        return False
    with io.open(path, 'w', encoding='utf-8') as f:
        f.write(s)
    print('OK', path, 'replacements=', len(pairs))
    return True

# ---------- 导航页：汇率条目文案 ----------
index_pairs = [
    ('<li><a href="./rate/" target="_blank" rel="noopener">汇率速查</a> - 查询 CNY/BYN、USD/BYN 汇率及趋势</li>',
     '<li><a href="./rate/" target="_blank" rel="noopener">汇率速查</a> - 查询 BYN 汇率</li>'),
]

# ---------- resume：文文(男) + 面面(女) 异地情侣，外星搞坏风格 ----------
r = []
# title / header
r.append(('<title>宇宙搞怪档案</title>', '<title>文文和面面的宇宙搞怪档案</title>'))
r.append(('<h1><a href="index.html">文文</a></h1>', '<h1><a href="index.html">文文和面面</a></h1>'))
r.append(('<h2>本人擅长<span>在太空搞坏东西</span>！！！</h2>',
          '<h2>我们擅长<span>隔着星系搞坏东西</span>！！！</h2>'))

# about 标题
r.append(('<h2>宇航员档案</h2> <p>想知道我怎么把空间站搞坏吗</p>',
          '<h2>双人宇航员档案</h2> <p>想知道我俩怎么隔着星系把空间站搞坏吗</p>'))
# 头像：两个放一起
r.append(('<div class="col-lg-4" data-aos="fade-right"> <img src="static1/picture/alien-cat.svg" class="img-fluid" alt="卡通动物外星人头像"> </div>',
          '<div class="col-lg-4" data-aos="fade-right"> <div class="d-flex justify-content-center align-items-center"> <img src="static1/picture/alien-cat.svg" class="img-fluid" style="width:46%;" alt="文文：火星搞坏队长"> <span style="font-size:28px;margin:0 4px;">💜</span> <img src="static1/picture/alien-fox.svg" class="img-fluid" style="width:46%;" alt="面面：金星星际设计师"> </div> </div>'))
# 职业头衔
r.append(('<h3>星际平面设计（主要搞坏排版）</h3>',
          '<h3>文文搞破坏 · 面面搞设计（合起来就是搞坏排版）</h3>'))
# 自我介绍段
r.append(('<p class="font-italic"> 我本来只想给星星排个队，结果把北斗七星摆成了表情包；宇宙这么大，总得有人负责把它搞得更热闹。 ———— 太空人 </p>',
          '<p class="font-italic"> 文文本来只想给星星拧螺丝，结果把北斗七星拧成了表情包；面面在另一颗星球远程善后，越帮越乱。宇宙这么大，总得有人负责把它搞得更热闹——比如隔着半个星系还在一起搞坏的我们。 ———— 文文和面面 </p>'))
# 两列信息：文文 / 面面
r.append(('<div class="col-lg-6"> <ul> <li><i class="icofont-rounded-right"></i> <strong>诞生:</strong> 宇宙大爆炸后不久</li> <li><i class="icofont-rounded-right"></i> <strong>网站:</strong> 黑洞边缘的小屋</li> <li><i class="icofont-rounded-right"></i> <strong>电话:</strong> 信号在黑洞里，收不到</li> <li><i class="icofont-rounded-right"></i> <strong>城市:</strong> 火星（暂住）</li> </ul> </div>',
          '<div class="col-lg-6"> <ul> <li><i class="icofont-rounded-right"></i> <strong>文文（男）:</strong> 火星基地搞坏队长</li> <li><i class="icofont-rounded-right"></i> <strong>坐标:</strong> 火星 3 号坑</li> <li><i class="icofont-rounded-right"></i> <strong>日常:</strong> 拆螺丝、修不好、再拆</li> <li><i class="icofont-rounded-right"></i> <strong>信号:</strong> 只收得到面面的</li> </ul> </div>'))
r.append(('<div class="col-lg-6"> <ul> <li><i class="icofont-rounded-right"></i> <strong>年龄:</strong> 按地球算三岁</li> <li><i class="icofont-rounded-right"></i> <strong>学历:</strong> 银河系肄业</li> <li><i class="icofont-rounded-right"></i> <strong>邮箱:</strong> dsc3120@qq.com</li> <li><i class="icofont-rounded-right"></i> <strong>职业:</strong> 星际搬砖工</li> </ul> </div>',
          '<div class="col-lg-6"> <ul> <li><i class="icofont-rounded-right"></i> <strong>面面（女）:</strong> 金星星际设计师</li> <li><i class="icofont-rounded-right"></i> <strong>坐标:</strong> 金星云层工作站</li> <li><i class="icofont-rounded-right"></i> <strong>日常:</strong> 排版、返工、远程救场</li> <li><i class="icofont-rounded-right"></i> <strong>邮箱:</strong> dsc3120@qq.com</li> </ul> </div>'))
# 性格长段
r.append(('<p> 本人性格比较平和、细致，在失重环境下也能稳住；擅长沟通，能和火星人、外星人以及空间站的螺丝顺利聊天。学习能力强，对新事物接受快，尤其擅长把新设备研究到彻底不能动，工作主动性高，搞坏也搞得很认真。 </p>',
          '<p> 文文性格平和、细致，在失重环境下也能稳住，尤其擅长把新设备研究到彻底不能动；面面细致又靠谱，能把文文搞坏的排版远程救回来（虽然经常一起越搞越乱）。我俩一个在火星、一个在金星，隔着半个星系，靠宇宙电波每天报到——异地很辛苦，但搞坏这件事，两个人一起才有意思。 </p>'))
# counts
r.append(('<span data-toggle="counter-up">100</span> <p>微笑出舱</p>', '<span data-toggle="counter-up">100</span> <p>一起搞坏</p>'))
r.append(('<span data-toggle="counter-up">100</span> <p>每天挖坑</p>', '<span data-toggle="counter-up">100</span> <p>异地天数</p>'))
r.append(('<span data-toggle="counter-up">100</span> <p>专心搞坏</p>', '<span data-toggle="counter-up">100</span> <p>跨星连线</p>'))
r.append(('<span data-toggle="counter-up">100</span> <p>跨星系聊天</p>', '<span data-toggle="counter-up">100</span> <p>互相救场</p>'))
# skills
r.append(('<h2>星技能</h2>', '<h2>双人星技能</h2>'))
r.append(('<span class="skill">光速修图 <i class="val">75%</i></span>', '<span class="skill">文文·光速修图 <i class="val">75%</i></span>'))
r.append(('<span class="skill">星轨绘制 <i class="val">75%</i></span>', '<span class="skill">面面·星轨绘制 <i class="val">75%</i></span>'))
r.append(('<span class="skill">陨石雕刻 <i class="val">70%</i></span>', '<span class="skill">文文·陨石雕刻 <i class="val">70%</i></span>'))
r.append(('<span class="skill">星际样式表 <i class="val">70%</i></span>', '<span class="skill">面面·星际样式表 <i class="val">70%</i></span>'))
r.append(('<span class="skill">外星脚本 <i class="val">70%</i></span>', '<span class="skill">文文·外星脚本 <i class="val">70%</i></span>'))
r.append(('<span class="skill">银河剪辑 <i class="val">55%</i></span>', '<span class="skill">面面·银河剪辑 <i class="val">55%</i></span>'))
# interests
r.append(('<h2>宇宙爱好</h2>', '<h2>我俩的宇宙爱好</h2>'))
r.append(('<h3>研究蓝屏</h3>', '<h3>一起研究蓝屏</h3>'))
r.append(('<h3>骑流星</h3>', '<h3>骑流星约会</h3>'))
r.append(('<h3>看月亮不睡</h3>', '<h3>隔空看月亮</h3>'))
r.append(('<h3>和外星人聊天</h3>', '<h3>和外星人聊八卦</h3>'))
# testimonials
r.append(('<h2>太空评价</h2>', '<h2>太空吃瓜评价</h2>'))
r.append(('这位同学在飞船上学习态度端正，能把空间站的所有螺丝都拆下来再装回去（虽然经常多出几颗）。富有挑战精神，创新地把实验样本当成了零食，生活上严于律己，宽以待人，连外星人都愿意跟他打招呼。',
          '文文在飞船上学习态度端正，能把空间站所有螺丝拆下来再装回去（虽然经常多出几颗）；面面则在金星那头远程指挥，隔着半个星系还配合得这么默契，这对异地情侣我服了。'))
r.append(('你是一个可以信赖的火星朋友。你一旦答应别人的事情，就一定会做到；如果你做不到，至少会先把飞船开走。与不同星球的人都能友好相处，聊天时总能站在别人的角度考虑问题，哪怕对方是三只眼的外星人。',
          '你俩是可以信赖的跨星系搭档。文文答应别人的事一定做到，做不到就先把飞船开走；面面总能把他开走的飞船再找回来。与不同星球的人都能友好相处，尤其是你俩之间的电波，甜得连三只眼的外星人都在偷听。'))
r.append(('这位银河老师为人热情，性格开朗，上课专心听讲，下课认真把实验器材拆开研究，还经常把螺丝装反。不用去想能飞多远，即使路途遥远，只要一步一个脚印，迟早能把空间站开到隔壁星系，顺便把路上的陨石都摆整齐。',
          '文文上课专心听讲，下课认真把实验器材拆开研究，还经常把螺丝装反；面面就负责在另一颗星球上把他骂回来。不用去想能飞多远，只要一步一个脚印，迟早能把空间站开到隔壁星系，顺便把路上的陨石都摆整齐，顺便结束异地。'))
# resume section
r.append(('<h2>太空工作</h2> <p>我的外太空体验</p>', '<h2>我们的太空工作</h2> <p>文文和面面的外太空体验</p>'))
r.append(('<h3 class="resume-title">星际证书</h3>', '<h3 class="resume-title">星际证书（两人合计）</h3>'))
r.append(('<h3 class="resume-title">星际教育</h3>', '<h3 class="resume-title">文文的星际教育</h3>'))
r.append(('<h3 class="resume-title">工作经历</h3>', '<h3 class="resume-title">我们的工作经历</h3>'))
# portfolio
r.append(('<h2>太空作品</h2> <p>我的太空垃圾</p>', '<h2>我们的太空作品</h2> <p>文文和面面的太空垃圾</p>'))
# contact
r.append(('<h2>宇宙信号</h2> <p>给地球发个信号</p>', '<h2>宇宙信号</h2> <p>给彼此发个信号（异地专用）</p>'))
r.append(('<h3>太空地址</h3> <p>火星基地 3 号坑</p>', '<h3>跨星系地址</h3> <p>文文：火星基地 3 号坑 / 面面：金星云层工作站</p>'))
r.append(('<h3>宇宙电话</h3> <p>信号飘在宇宙里</p>', '<h3>宇宙电话</h3> <p>信号飘在宇宙里，只在互发时在线</p>'))

ok1 = apply('index.html', index_pairs)
ok2 = apply('resume/index.html', r)
sys.exit(0 if (ok1 and ok2) else 1)
