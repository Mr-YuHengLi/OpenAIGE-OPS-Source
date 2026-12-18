"""Fixed UTC+8 calendar for OPS jobs. Expressions select times, never commands."""
from bisect import bisect_right
from datetime import date, timedelta
from functools import lru_cache
import re

DAY=86400
ZONE=8*3600
EPOCH=date(1970,1,1)

def field(text,low,high):
    values=set()
    for part in text.split(','):
        match=re.fullmatch(r'(\*|[0-9]{1,2}(?:-[0-9]{1,2})?)(?:/([0-9]{1,2}))?',part)
        if not match:raise ValueError('请使用数字、逗号、范围或步长')
        token,step=match.groups()
        if token=='*':a,b=low,high
        elif '-' in token:a,b=map(int,token.split('-'))
        elif step:raise ValueError('步长前请使用 * 或数字范围')
        else:a=b=int(token)
        step=int(step or 1)
        if not low<=a<=b<=high or not 1<=step<=high-low+1:
            raise ValueError(f'取值须在 {low}–{high} 之间，范围不能倒置，步长须有效')
        values.update(range(a,b+1,step))
    return values

@lru_cache(maxsize=128)
def parse(expr,backup):
    parts=expr.split()
    if len(parts)!=5:raise ValueError('Cron 须包含五项：分 时 日 月 星期')
    minutes,hours,days,months,week=[field(x,*bounds) for x,bounds in
        zip(parts,[(0,59),(0,23),(1,31),(1,12),(0,7)])]
    if 7 in week:week.add(0)
    times=sorted(h*3600+m*60 for h in hours for m in minutes)
    spacing=3600 if backup else 300
    if any(b-a<spacing for a,b in zip(times,times[1:]+[times[0]+DAY])):
        raise ValueError('备份任务每天各时段至少间隔 1 小时' if backup else '各执行时段至少间隔 5 分钟')
    either=not (parts[2].startswith('*') or parts[4].startswith('*'))
    return times,days,months,week,either

def rule(j):
    at=j.get('at')
    if not isinstance(at,str) or not re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]',at):
        raise ValueError('执行时间无效')
    expr=j.get('cron','')
    if not isinstance(expr,str) or len(expr)>96 or not expr.isascii():
        raise ValueError('Cron 过长或含无效字符')
    return parse(expr or f'{at[3:]} {at[:2]} * * *',j['kind']=='backup')

def slot(j,ts,forward=True):
    times,days,months,week,either=rule(j)
    number,second=divmod(ts+ZONE,DAY)
    step=1 if forward else -1
    # Covers even the leap-day gap across a non-leap century.
    for offset in range(0,366*8+1):
        n=number+step*offset
        day=EPOCH+timedelta(days=n)
        if day.month not in months:continue
        dom,dow=day.day in days,day.isoweekday()%7 in week
        if not ((dom or dow) if either else (dom and dow)):continue
        if offset:idx=0 if forward else len(times)-1
        else:idx=bisect_right(times,second)-(0 if forward else 1)
        if 0<=idx<len(times):return n*DAY-ZONE+times[idx]
    raise ValueError('日期组合没有可用的执行时间')

def preview(j,ts):
    result=[]
    for _ in range(3):
        ts=slot(j,ts)
        result.append(ts)
    return result

def plan(j,last,ts):
    if not j['enabled']:return dict(paused=True)
    start=j.get('enabledAt',0)
    due=slot(j,ts,False)
    upcoming=slot(j,ts)
    ran=last.get('time',0)
    retry=last.get('retryAt',0)
    attempt=last.get('attempt',0)
    # Preserve old daily tasks: before today's time only yesterday's retry is eligible.
    eligible=due>=start and (j.get('cron') or due>=(ts+ZONE)//DAY*DAY-ZONE)
    retrying=(due>=start and last.get('scheduledAt')==due and attempt in (1,2)
              and 0<retry<upcoming and last.get('status','').startswith('失败：'))
    pending=bool(eligible and ran<due)
    when=retry if retrying else due if pending else upcoming
    late=ts-when>300 or bool(not eligible and due>=start and 0<ran<due and ts-due>300)
    if pending and not late and j.get('cron') and start:
        previous=slot(j,due-1,False)
        late=previous>=start and ran<previous and ts-previous>300
    return dict(due=when,late=late,retrying=retrying,scheduledAt=due,until=upcoming,
                attempt=attempt+1 if retrying else 1,ready=ts>=when)
