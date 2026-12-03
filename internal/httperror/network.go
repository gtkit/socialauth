package httperror

import (
	"errors"

	"github.com/gtkit/socialauth"
)

// WrapNetworkError 用固定的操作说明返回出站失败，避免请求 URL 或底层错误文本泄露凭证。
func WrapNetworkError(operation string, cause error) error {
	return &networkError{
		operation: operation,
		matchCause: func(target error) bool {
			return errors.Is(cause, target)
		},
	}
}

type networkError struct {
	operation  string
	matchCause func(error) bool
}

func (e *networkError) Error() string {
	return socialauth.ErrNetworkError.Error() + ": " + e.operation
}

// Is 保留调用方对取消、超时及其他底层错误的分类判断。
func (e *networkError) Is(target error) bool {
	return e.matchCause(target)
}

// Unwrap 仅暴露安全哨兵，避免从返回的错误链中取出原始请求 URL。
func (e *networkError) Unwrap() error {
	return socialauth.ErrNetworkError
}
