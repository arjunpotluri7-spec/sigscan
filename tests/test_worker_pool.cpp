#include <gtest/gtest.h>

#include <atomic>
#include <cstddef>
#include <stdexcept>
#include <vector>

#include "sigscan/worker_pool.hpp"

#ifndef _WIN32
#include <sys/resource.h>
#endif

namespace sigscan {
namespace {

TEST(WorkerPool, EveryIndexRunsExactlyOnce) {
  for (const unsigned threads : {0U, 1U, 2U, 8U, 64U}) {
    std::vector<std::atomic<int>> runs(1000);
    run_parallel(runs.size(), threads, [&](std::size_t i) { ++runs[i]; });
    for (const auto& n : runs) {
      ASSERT_EQ(n.load(), 1) << threads << " threads";
    }
  }
  run_parallel(0, 4, [](std::size_t) { FAIL() << "nothing to run"; });
}

TEST(WorkerPool, TaskExceptionReachesTheCaller) {
  auto boom = [](std::size_t i) {
    if (i == 7) {
      throw std::runtime_error("task 7");
    }
  };
  EXPECT_THROW(run_parallel(100, 1, boom), std::runtime_error);
  EXPECT_THROW(run_parallel(100, 4, boom), std::runtime_error);
}

#ifndef _WIN32
TEST(WorkerPool, WorksWhenNoMoreThreadsCanStart) {
  // Linux counts threads against this limit for normal users, so starting one fails here. (root
  // and macOS are not limited this way; there the test only checks the normal path.)
  struct rlimit old{};
  ASSERT_EQ(::getrlimit(RLIMIT_NPROC, &old), 0);
  struct rlimit low = old;
  low.rlim_cur = 1;
  ASSERT_EQ(::setrlimit(RLIMIT_NPROC, &low), 0);
  std::atomic<int> done{0};
  run_parallel(100, 8, [&](std::size_t) { ++done; });
  ::setrlimit(RLIMIT_NPROC, &old);
  EXPECT_EQ(done.load(), 100);
}
#endif

}  // namespace
}  // namespace sigscan
