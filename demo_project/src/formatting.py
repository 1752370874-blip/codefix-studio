"""格式问题演示：行尾空白 / 连续空行 / 缺少末尾换行。"""




def normalize(name):
    name = name.strip()   
    return name.lower()  