# 定义编译器
CC=gcc

# 定义编译选项
CFLAGS=-Wall -g # 添加-g选项以生成调试信息
LDFLAGS=-lpcap # 链接libpcap库

# 定义目标可执行文件名
TARGET=send_frame

# 定义源文件
SRCS=send_frame.c

# 定义对象文件，通过替换.c为.o来获得
OBJS=$(SRCS:.c=.o)

# 默认目标，依赖于最终的可执行文件
all: $(TARGET)

# 可执行文件的目标规则
$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

# 生成目标文件的规则
%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

# 清理编译生成的文件
clean:
	rm -f $(OBJS) $(TARGET)

# 标记clean为目标伪目标
.PHONY: clean all