// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2021 Datadog, Inc.

#include "common/gtest_utils.hpp"
#include "condition/cmdi_detector.hpp"
#include "platform.hpp"

using namespace ddwaf;
using namespace ddwaf::test;
using namespace std::literals;

namespace {

template <typename... Args> std::vector<condition_parameter> gen_param_def(Args... addresses)
{
    return {{{{std::string{addresses}, get_target_index(addresses)}}}...};
}

std::string generate_resource_string(const std::vector<std::string> &resource)
{
    std::string resource_str;
    for (const auto &arg : resource) {
        if (!resource_str.empty()) {
            resource_str.append(" \"");
            resource_str.append(arg);
            resource_str.append("\"");
        } else {
            resource_str.append(arg);
        }
    }
    return resource_str;
}

TEST(TestCmdiDetector, InvalidType)
{
    cmdi_detector cond{{gen_param_def("server.sys.exec.cmd", "server.request.query")}};

    auto root = object_builder_da::map(
        {{"server.sys.exec.cmd", object_builder_da::map()}, {"server.request.query", "whatever"}});

    auto store = test::make_store();
    store.insert_and_apply(std::move(root));

    ddwaf::timer deadline{2s};
    condition_cache cache;
    ASSERT_FALSE(cond.eval(cache, store, {}, {}, deadline));
}

TEST(TestCmdiDetector, EmptyResource)
{
    cmdi_detector cond{{gen_param_def("server.sys.exec.cmd", "server.request.query")}};

    auto root = object_builder_da::map({{"server.sys.exec.cmd", object_builder_da::array()},
        {"server.request.query", "whatever"}});

    auto store = test::make_store();
    store.insert_and_apply(std::move(root));

    ddwaf::timer deadline{2s};
    condition_cache cache;
    ASSERT_FALSE(cond.eval(cache, store, {}, {}, deadline));
}

TEST(TestCmdiDetector, NoInjection)
{
    cmdi_detector cond{{gen_param_def("server.sys.exec.cmd", "server.request.query")}};

    std::vector<std::pair<std::vector<std::string>, std::string>> samples{
        {{"ls", "-l", "/file/in/repository"}, "whatever"},
        {{"ls", "-l", "/file/in/repository"}, "whatever"},
        {{"long-exec-name", "-l", "/file/in/repository"}, "whatever"},
        {{"/usr/bin/reboot"}, "whatever"},
        {{"/usr/bin/reboot", "-f"}, "whatever"},
        {{"/usr/bin/reboot", "-f"}, "whatever"},
        {{"/usr/bin/reboot", "-f"}, "whatever"},
        {{"/usr/bin/reboot", "-f"}, "whatever"},
        {{"/usr/bin/reboot", "-f"}, "whatever"},
        {{"//usr//bin//reboot"}, "whatever"},
        {{"//usr//bin//reboot", "-f"}, "whatever"},
        {{R"(C:\\Temp\\script.ps1)"}, "whatever"},
        {{R"(C:\Temp\script.ps1)"}, "whatever"},
        {{"C:/bin/powershell.exe"}, "whatever"},
        {{"C:/bin/powershell.exe", "-Command", "ls -l $file ; cat /etc/passwd"}, "whatever"},
        {{"/usr/bin/ash", "-c", "ls -l $file ; cat /etc/passwd"}, "whatever"},
        {{"/usr/bin/ash", "-c", "ls -l ; $(cat $file)"}, "whatever"},
        {{"/usr/bin/ash", "-c", "\n -l ; $(cat $file)"}, "whatever"},
        {{"/usr/bin/psh", "-c", "ls -l ; $(cat $file)"}, "whatever"},
        {{"/usr/bin/bash", "-Command", "\"ls -l ; $(cat $file)\""}, "whatever"},
        {{"/usr/bin/ksh", "getconf PAGESIZE"}, "whatever"},
        {{"/usr/bin/rksh", "cat hello"}, "whatever"},
        {{"/usr/bin/fish", "--command=\"cat hello\""}, "whatever"},
        {{"/usr/bin/fish", "--command='cat hello'"}, "whatever"},
        {{"/usr/bin/fish", "--command=cat hello"}, "whatever"},
    };

    for (const auto &[resource, param] : samples) {
        auto root = object_builder_da::map({{"server.request.query", param}});

        auto array = root.emplace("server.sys.exec.cmd", object_builder_da::array());

        for (const auto &arg : resource) { array.emplace_back(arg); }

        auto store = test::make_store();
        store.insert_and_apply(std::move(root));

        ddwaf::timer deadline{2s};
        condition_cache cache;
        ASSERT_FALSE(cond.eval(cache, store, {}, {}, deadline));
    }
}

TEST(TestCmdiDetector, NoExecutableInjection)
{
    cmdi_detector cond{{gen_param_def("server.sys.exec.cmd", "server.request.query")}};

    std::vector<std::pair<std::vector<std::string>, std::string>> samples{
        {{"ls", "-l", "/file/in/repository"}, "/usr/bin/ls"},
        {{"ls", "-l", "/file/in/repository"}, "ls"},
        {{"long-exec-name", "-l", "/file/in/repository"}, "long-exec-name"},
        {{"/usr/bin/reboot"}, "reboot"},
        {{"/usr/bin/reboot", "-f"}, "unrelated.exe"},
        {{"/usr/bin/reboot", "-f"}, "/bin/unrelated.exe"},
        {{"/usr/bin/reboot", "-f"}, "/usr"},
        {{"/usr/bin/reboot", "-f"}, "usr"},
        {{"/usr/bin/reboot", "-f"}, "-f"},
        {{"//usr//bin//reboot"}, "usr//bin//reboot"},
        {{"//usr//bin//reboot", "-f"}, "//usr//bin//eboot"},
        {{R"(C:\\Temp\\script.ps1)"}, R"(C:\\Temp\script.ps1)"},
        {{R"(C:\Temp\script.ps1)"}, R"(C:\Temp\script.ps)"},
        {{"C:/bin/powershell.exe"}, ":/bin/powershell.exe"},
    };

    for (const auto &[resource, param] : samples) {
        auto root = object_builder_da::map({{"server.request.query", param}});

        auto array = root.emplace("server.sys.exec.cmd", object_builder_da::array());

        for (const auto &arg : resource) { array.emplace_back(arg); }

        auto store = test::make_store();
        store.insert_and_apply(std::move(root));

        ddwaf::timer deadline{2s};
        condition_cache cache;
        ASSERT_FALSE(cond.eval(cache, store, {}, {}, deadline));
    }
}

TEST(TestCmdiDetector, NoShellInjection)
{
    cmdi_detector cond{{gen_param_def("server.sys.exec.cmd", "server.request.query")}};

    std::vector<std::pair<std::vector<std::string>, std::string>> samples{
        {{"C:/bin/powershell.exe", "-Command", "ls -l $file ; cat /etc/passwd"}, "-l $file"},
        {{"/usr/bin/ash", "-c", "ls -l $file ; cat /etc/passwd"}, "cat"},
        {{"/usr/bin/ash", "-c", "ls -l ; $(cat $file)"}, "-l"},
        {{"/usr/bin/ash", "-c", "\n -l ; $(cat $file)"}, "\n"},
        {{"/usr/bin/psh", "-c", "ls -l ; $(cat $file)"}, "ls -l"},
        {{"/usr/bin/bash", "-Command", "\"ls -l ; $(cat $file)\""}, "ls -l"},
        {{"/usr/bin/ksh", "getconf PAGESIZE"}, "get"},
        {{"/usr/bin/rksh", "cat hello"}, "hello"},
        {{"/usr/bin/fish", "--command=\"cat hello\""}, "hello"},
        {{"/usr/bin/fish", "--command='cat hello'"}, "hello"},
        {{"/usr/bin/fish", "--command=cat hello"}, "hello"},
        {{"bash", "-c",
             "file -b --mime '/tmp/ForumEntr-avec "
             "kedge20160204-37527-ctbhbi20160204-37527-tuzome.png'"},
            "file"},
        {{"bash", "file -b --mime '/tmp/ForumEntr-avec "
                  "kedge20160204-37527-ctbhbi20160204-37527-tuzome.png'"},
            "file -b --mime"},
        {{"/bin/sh", "file -b --mime '/tmp/ForumEntr-avec "
                     "kedge20160204-37527-ctbhbi20160204-37527-tuzome.png'"},
            "file -e"},
        {{"dash", "echo hello"}, "b"},
        {{"/bin/zsh", "phantomjs /vendor/assets/javascripts/highcharts/highcharts-convert.js "
                      "-infile /app/tmp/highcharts/json/input.json -outfile "
                      "/app/tmp/highcharts/png/survey_641_chart.png -width 700 2>&1"},
            "641"},
        {{"/sh", "/usr/bin/generate.sh --margin-bottom 20mm --margin-top 27mm --print-media-type "
                 "--header-html https://url/blabla-bla --footer-html https://url/blabla-bla "
                 "https://url/blabla-bla -"},
            "blabla-bla"},
        {{"/bin/fish", "ls -l -r -t"}, "-r -t"},
    };

    for (const auto &[resource, param] : samples) {
        auto root = object_builder_da::map({{"server.request.query", param}});

        auto array = root.emplace("server.sys.exec.cmd", object_builder_da::array());

        for (const auto &arg : resource) { array.emplace_back(arg); }

        auto store = test::make_store();
        store.insert_and_apply(std::move(root));

        ddwaf::timer deadline{2s};
        condition_cache cache;
        ASSERT_FALSE(cond.eval(cache, store, {}, {}, deadline));
    }
}

TEST(TestCmdiDetector, ExecutableInjectionLinux)
{
    system_platform_override spo{platform::linux};

    cmdi_detector cond{{gen_param_def("server.sys.exec.cmd", "server.request.query")}};

    std::vector<std::tuple<std::vector<std::string>, std::string, std::string>> samples{
        {{"/usr/bin/reboot"}, "/usr/bin/reboot", "/usr/bin/reboot"},
        {{"/usr/bin/reboot", "-f"}, "/usr/bin/reboot", "/usr/bin/reboot"},
        {{"//usr//bin//reboot"}, "//usr//bin//reboot", "//usr//bin//reboot"},
        {{"//usr//bin//reboot", "-f"}, "//usr//bin//reboot", "//usr//bin//reboot"},
        {{"bin/reboot", "-f"}, "bin/reboot", "bin/reboot"},
        {{"../reboot", "-f"}, "../reboot", "../reboot"},
        {{"/reboot", "-f"}, "/reboot", "/reboot"},
        {{"/bin/../usr/bin/reboot", "-f"}, "/bin/../usr/bin/reboot", "/bin/../usr/bin/reboot"},
    };

    for (const auto &[resource, param, expected] : samples) {
        auto root = object_builder_da::map({{"server.request.query", param}});

        auto array = root.emplace("server.sys.exec.cmd", object_builder_da::array());

        std::string resource_str = generate_resource_string(resource);
        for (const auto &arg : resource) { array.emplace_back(arg); }

        auto store = test::make_store();
        store.insert_and_apply(std::move(root));

        ddwaf::timer deadline{2s};
        condition_cache cache;
        ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline));

        EXPECT_TRUE(cache.match);
        EXPECT_STRV(cache.match->args[0].address, "server.sys.exec.cmd");
        EXPECT_STRV(cache.match->args[0].resolved, resource_str);
        EXPECT_TRUE(cache.match->args[0].key_path.empty());

        EXPECT_STRV(cache.match->args[1].address, "server.request.query");
        EXPECT_STR(cache.match->args[1].resolved, expected);
        EXPECT_TRUE(cache.match->args[1].key_path.empty());

        EXPECT_STR(cache.match->highlights[0], expected);
    }
}

TEST(TestCmdiDetector, ExecutableInjectionWindows)
{
    system_platform_override spo{platform::windows};

    cmdi_detector cond{{gen_param_def("server.sys.exec.cmd", "server.request.query")}};

    std::vector<std::tuple<std::vector<std::string>, std::string, std::string>> samples{
        {{"/usr/bin/reboot"}, "/usr/bin/reboot", "/usr/bin/reboot"},
        {{"/usr/bin/reboot", "-f"}, "/usr/bin/reboot", "/usr/bin/reboot"},
        {{"//usr//bin//reboot"}, "//usr//bin//reboot", "//usr//bin//reboot"},
        {{"//usr//bin//reboot", "-f"}, "//usr//bin//reboot", "//usr//bin//reboot"},
        {{"bin/reboot", "-f"}, "bin/reboot", "bin/reboot"},
        {{"../reboot", "-f"}, "../reboot", "../reboot"},
        {{"/reboot", "-f"}, "/reboot", "/reboot"},
        {{"/bin/../usr/bin/reboot", "-f"}, "/bin/../usr/bin/reboot", "/bin/../usr/bin/reboot"},
        {{R"(C:\\Temp\\script.ps1)"}, R"(C:\\Temp\\script.ps1)", R"(C:\\Temp\\script.ps1)"},
        {{R"(C:\Temp\script.ps1)"}, R"(C:\Temp\script.ps1)", R"(C:\Temp\script.ps1)"},
        {{"C:/bin/powershell.exe"}, "C:/bin/powershell.exe", "C:/bin/powershell.exe"},
    };

    for (const auto &[resource, param, expected] : samples) {
        auto root = object_builder_da::map({{"server.request.query", param}});

        auto array = root.emplace("server.sys.exec.cmd", object_builder_da::array());

        std::string resource_str = generate_resource_string(resource);
        for (const auto &arg : resource) { array.emplace_back(arg); }

        auto store = test::make_store();
        store.insert_and_apply(std::move(root));

        ddwaf::timer deadline{2s};
        condition_cache cache;
        ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline));

        EXPECT_TRUE(cache.match);
        EXPECT_STRV(cache.match->args[0].address, "server.sys.exec.cmd");
        EXPECT_STR(cache.match->args[0].resolved, resource_str);
        EXPECT_TRUE(cache.match->args[0].key_path.empty());

        EXPECT_STRV(cache.match->args[1].address, "server.request.query");
        EXPECT_STR(cache.match->args[1].resolved, expected);
        EXPECT_TRUE(cache.match->args[1].key_path.empty());

        EXPECT_STR(cache.match->highlights[0], expected);
    }
}

TEST(TestCmdiDetector, ExecutableWithSpacesInjection)
{
    cmdi_detector cond{{gen_param_def("server.sys.exec.cmd", "server.request.query")}};

    std::vector<std::tuple<std::vector<std::string>, std::string, std::string>> samples{
        {{"   /usr/bin/ls         ", "-l", "/file/in/repository"}, " /usr/bin/ls ", "/usr/bin/ls"},
        {{"  /usr/bin/ls\n", "-l", "/file/in/repository"}, " /usr/bin/ls\n", "/usr/bin/ls"},
        {{"\t/usr/bin/ls\n", "-l", "/file/in/repository"}, "/usr/bin/ls", "/usr/bin/ls"},
        {{"/usr/bin/ls", "-l", "/file/in/repository"}, "\t   /usr/bin/ls   \n", "/usr/bin/ls"},
        {{"   //usr//bin//reboot\t\n"}, "//usr//bin//reboot", "//usr//bin//reboot"},
        {{" /usr/bin/reboot", "-f"}, "     /usr/bin/reboot        ", "/usr/bin/reboot"},
        {{" /usr/bin/reboot\v", "-f"}, "     /usr/bin/reboot        ", "/usr/bin/reboot"},
        {{"\r \r /usr/bin/reboot\v", "-f"}, "\v \n  /usr/bin/reboot        ", "/usr/bin/reboot"},
    };

    for (const auto &[resource, param, expected] : samples) {
        auto root = object_builder_da::map({{"server.request.query", param}});

        auto array = root.emplace("server.sys.exec.cmd", object_builder_da::array());

        std::string resource_str = generate_resource_string(resource);
        for (const auto &arg : resource) { array.emplace_back(arg); }

        auto store = test::make_store();
        store.insert_and_apply(std::move(root));

        ddwaf::timer deadline{2s};
        condition_cache cache;
        ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline));

        EXPECT_TRUE(cache.match);
        EXPECT_STRV(cache.match->args[0].address, "server.sys.exec.cmd");
        EXPECT_STR(cache.match->args[0].resolved, resource_str);
        EXPECT_TRUE(cache.match->args[0].key_path.empty());

        EXPECT_STRV(cache.match->args[1].address, "server.request.query");
        EXPECT_STR(cache.match->args[1].resolved, expected);
        EXPECT_TRUE(cache.match->args[1].key_path.empty());

        EXPECT_STR(cache.match->highlights[0], expected);
    }
}

TEST(TestCmdiDetector, LinuxShellInjection)
{
    system_platform_override spo{platform::linux};

    cmdi_detector cond{{gen_param_def("server.sys.exec.cmd", "server.request.query")}};

    std::vector<std::pair<std::vector<std::string>, std::string>> samples{
        {{"sh", "-c", "ls -l"}, "ls -l"},
        {{"/sh", "-c", "ls -l"}, "ls -l"},
        {{"/bin/sh", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/sh", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/sh", "-ci", "ls -l"}, "ls -l"},
        {{"/usr/bin/sh", "-ic", "ls -l"}, "ls -l"},
        {{"/usr/bin/sh", "-c", "-i", "ls -l"}, "ls -l"},

        {{"bash", "-c", "ls -l"}, "ls -l"},
        {{"/bash", "-c", "ls -l"}, "ls -l"},
        {{"/bin/bash", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/bash", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/bash", "-ci", "ls -l"}, "ls -l"},
        {{"/usr/bin/bash", "-ic", "ls -l"}, "ls -l"},
        {{"/usr/bin/bash", "-c", "-i", "ls -l"}, "ls -l"},
        {{"/usr/bin/bash", "-c", "--", "ls -l"}, "ls -l"},
        {{"/usr/bin/bash", "--init-file", "whatever", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/bash", "--rcfile", ".bashrc", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/bash", "-co", "errexit", "ls -l"}, "ls -l"},
        {{"/usr/bin/bash", "+o", "errexit", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/bash", "-o", "errexit", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/bash", "-c", "+o", "errexit", "ls -l"}, "ls -l"},
        {{"/usr/bin/bash", "-c", "-o", "errexit", "ls -l"}, "ls -l"},
        {{"/usr/bin/bash", "-c", "-o", "errexit", "--", "ls -l"}, "ls -l"},
        {{"/usr/bin/bash", "+O", "extglob", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/bash", "-O", "extglob", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/bash", "-cO", "extglob", "ls -l"}, "ls -l"},
        {{"/usr/bin/bash", "-c", "+O", "extglob", "ls -l"}, "ls -l"},
        {{"/usr/bin/bash", "-c", "-O", "extglob", "ls -l"}, "ls -l"},
        {{"/usr/bin/bash", "-c", "-O", "extglob", "--", "ls -l"}, "ls -l"},

        {{"ksh", "-c", "ls -l"}, "ls -l"},
        {{"/ksh", "-c", "ls -l"}, "ls -l"},
        {{"/bin/ksh", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/ksh", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/ksh", "-ci", "ls -l"}, "ls -l"},
        {{"/usr/bin/ksh", "-ic", "ls -l"}, "ls -l"},
        {{"/usr/bin/ksh", "-c", "-i", "ls -l"}, "ls -l"},
        {{"/usr/bin/ksh", "ls -l"}, "ls -l"},
        {{"/usr/bin/ksh", "--", "ls -l"}, "ls -l"},
        {{"/usr/bin/ksh", "-c", "--posix", "ls -l"}, "ls -l"},
        {{"/usr/bin/ksh", "--posix", "ls -l"}, "ls -l"},
        {{"/usr/bin/ksh", "--posix", "-o", "errexit", "ls -l"}, "ls -l"},
        {{"/usr/bin/ksh", "-c", "--posix", "-o", "errexit", "ls -l"}, "ls -l"},
        {{"/usr/bin/ksh", "+o", "errexit", "--posix", "ls -l"}, "ls -l"},
        {{"/usr/bin/ksh", "-c", "+o", "errexit", "--posix", "ls -l"}, "ls -l"},
        {{"/usr/bin/ksh", "-T", "007", "ls -l"}, "ls -l"},
        {{"/usr/bin/ksh", "-c", "-T", "007", "ls -l"}, "ls -l"},
        {{"/usr/bin/ksh", "-co", "errexit", "ls -l"}, "ls -l"},
        {{"/usr/bin/ksh", "-oc", "errexit", "ls -l"}, "ls -l"},

        {{"rksh", "-c", "ls -l"}, "ls -l"},
        {{"/rksh", "-c", "ls -l"}, "ls -l"},
        {{"/bin/rksh", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/rksh", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/rksh", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/rksh", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/rksh", "-ci", "ls -l"}, "ls -l"},
        {{"/usr/bin/rksh", "-ic", "ls -l"}, "ls -l"},
        {{"/usr/bin/rksh", "-c", "-i", "ls -l"}, "ls -l"},
        {{"/usr/bin/rksh", "ls -l"}, "ls -l"},
        {{"/usr/bin/rksh", "--", "ls -l"}, "ls -l"},
        {{"/usr/bin/rksh", "-c", "--posix", "ls -l"}, "ls -l"},
        {{"/usr/bin/rksh", "--posix", "ls -l"}, "ls -l"},
        {{"/usr/bin/rksh", "--posix", "-o", "errexit", "ls -l"}, "ls -l"},
        {{"/usr/bin/rksh", "-c", "--posix", "-o", "errexit", "ls -l"}, "ls -l"},
        {{"/usr/bin/rksh", "+o", "errexit", "--posix", "ls -l"}, "ls -l"},
        {{"/usr/bin/rksh", "-c", "+o", "errexit", "--posix", "ls -l"}, "ls -l"},
        {{"/usr/bin/rksh", "-T", "007", "ls -l"}, "ls -l"},
        {{"/usr/bin/rksh", "-c", "-T", "007", "ls -l"}, "ls -l"},
        {{"/usr/bin/rksh", "-co", "errexit", "ls -l"}, "ls -l"},
        {{"/usr/bin/rksh", "-oc", "errexit", "ls -l"}, "ls -l"},

        {{"fish", "-c", "ls -l"}, "ls -l"},
        {{"/fish", "-c", "ls -l"}, "ls -l"},
        {{"/bin/fish", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/fish", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/fish", "-ci", "ls -l"}, "ls -l"},
        {{"/usr/bin/fish", "-ic", "ls -l"}, "ls -l"},
        {{"/usr/bin/fish", "--command", "ls -l"}, "ls -l"},
        {{"/usr/bin/fish", "--command=ls -l"}, "ls -l"},
        {{"/usr/bin/fish", "--command=\"ls -l\""}, "ls -l"},
        {{"/usr/bin/fish", "--command='ls -l'"}, "ls -l"},

        {{"zsh", "-c", "ls -l"}, "ls -l"},
        {{"/zsh", "-c", "ls -l"}, "ls -l"},
        {{"/bin/zsh", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/zsh", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/zsh", "-ci", "ls -l"}, "ls -l"},
        {{"/usr/bin/zsh", "-ic", "ls -l"}, "ls -l"},
        {{"/usr/bin/zsh", "-c", "-i", "ls -l"}, "ls -l"},
        {{"/usr/bin/zsh", "-co", "errexit", "ls -l"}, "ls -l"},
        {{"/usr/bin/zsh", "+o", "errexit", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/zsh", "-o", "errexit", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/zsh", "-c", "+o", "errexit", "ls -l"}, "ls -l"},
        {{"/usr/bin/zsh", "-c", "-o", "errexit", "ls -l"}, "ls -l"},
        {{"/usr/bin/zsh", "-c", "-o", "errexit", "--", "ls -l"}, "ls -l"},

        {{"dash", "-c", "ls -l"}, "ls -l"},
        {{"/dash", "-c", "ls -l"}, "ls -l"},
        {{"/bin/dash", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/dash", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/dash", "-ci", "ls -l"}, "ls -l"},
        {{"/usr/bin/dash", "-ic", "ls -l"}, "ls -l"},
        {{"/usr/bin/dash", "-c", "+x", "ls -l"}, "ls -l"},
        {{"/usr/bin/dash", "-c", "-i", "ls -l"}, "ls -l"},
        {{"/usr/bin/dash", "-c", "--", "ls -l"}, "ls -l"},
        {{"/usr/bin/dash", "-c", "+o", "errexit", "ls -l"}, "ls -l"},
        {{"/usr/bin/dash", "-c", "-o", "errexit", "ls -l"}, "ls -l"},
        {{"/usr/bin/dash", "-co", "errexit", "ls -l"}, "ls -l"},
        {{"/usr/bin/dash", "-oc", "errexit", "ls -l"}, "ls -l"},

        {{"ash", "-c", "ls -l"}, "ls -l"},
        {{"/ash", "-c", "ls -l"}, "ls -l"},
        {{"/bin/ash", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/ash", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/ash", "-ci", "ls -l"}, "ls -l"},
        {{"/usr/bin/ash", "-ic", "ls -l"}, "ls -l"},
        {{"/usr/bin/ash", "-c", "-i", "ls -l"}, "ls -l"},
        {{"/usr/bin/ash", "-c", "+x", "ls -l"}, "ls -l"},
        {{"/usr/bin/ash", "-c", "+x", "ls -l"}, "ls -l"},
        {{"/usr/bin/ash", "-c", "-i", "ls -l"}, "ls -l"},
        {{"/usr/bin/ash", "-c", "--", "ls -l"}, "ls -l"},
        {{"/usr/bin/ash", "-c", "+o", "errexit", "ls -l"}, "ls -l"},
        {{"/usr/bin/ash", "-c", "-o", "errexit", "ls -l"}, "ls -l"},
        {{"/usr/bin/ash", "-co", "errexit", "ls -l"}, "ls -l"},
        {{"/usr/bin/ash", "-oc", "errexit", "ls -l"}, "ls -l"},

        {{"/usr/bin/bash", "-c", "+x", "ls -l"}, "ls -l"},
        {{"/usr/bin/bash", "-c", "+x", "-i", "ls -l"}, "ls -l"},
        {{"/usr/bin/ksh", "-c", "+x", "ls -l"}, "ls -l"},
        {{"/usr/bin/ksh", "+x", "ls -l"}, "ls -l"},
        {{"/usr/bin/rksh", "-c", "+x", "ls -l"}, "ls -l"},
        {{"/usr/bin/rksh", "+x", "ls -l"}, "ls -l"},
        {{"/usr/bin/fish", "-c", "ls -l"}, "ls -l"},
        {{"/usr/bin/zsh", "-c", "+x", "ls -l"}, "ls -l"},
        {{"/usr/bin/dash", "-c", "+x", "ls -l"}, "ls -l"},
        {{"/usr/bin/ash", "-c", "+x", "ls -l"}, "ls -l"},

        // Double quote removal
        {{"/usr/bin/bash", "-c", "+x", R"("ls -l")"}, "ls -l"},
        {{"/usr/bin/bash", "-c", "+x", "-i", R"("ls -l")"}, "ls -l"},
        {{"/usr/bin/ksh", "-c", "+x", R"("ls -l")"}, "ls -l"},
        {{"/usr/bin/ksh", "+x", R"("ls -l")"}, "ls -l"},
        {{"/usr/bin/rksh", "-c", "+x", R"("ls -l")"}, "ls -l"},
        {{"/usr/bin/rksh", "+x", R"("ls -l")"}, "ls -l"},
        {{"/usr/bin/fish", "-c", R"("ls -l")"}, "ls -l"},
        {{"/usr/bin/zsh", "-c", "+x", R"("ls -l")"}, "ls -l"},
        {{"/usr/bin/dash", "-c", "+x", R"("ls -l")"}, "ls -l"},
        {{"/usr/bin/ash", "-c", "+x", R"("ls -l")"}, "ls -l"},

        // Single quote removal
        {{"/usr/bin/bash", "-c", "+x", R"('ls -l')"}, "ls -l"},
        {{"/usr/bin/bash", "-c", "+x", "-i", R"('ls -l')"}, "ls -l"},
        {{"/usr/bin/ksh", "-c", "+x", R"('ls -l')"}, "ls -l"},
        {{"/usr/bin/ksh", "+x", R"('ls -l')"}, "ls -l"},
        {{"/usr/bin/rksh", "-c", "+x", R"('ls -l')"}, "ls -l"},
        {{"/usr/bin/rksh", "+x", R"('ls -l')"}, "ls -l"},
        {{"/usr/bin/fish", "-c", R"('ls -l')"}, "ls -l"},
        {{"/usr/bin/zsh", "-c", "+x", R"('ls -l')"}, "ls -l"},
        {{"/usr/bin/dash", "-c", "+x", R"('ls -l')"}, "ls -l"},
        {{"/usr/bin/ash", "-c", "+x", R"('ls -l')"}, "ls -l"},

        // Linux powershell....
        {{"powershell", "-Command", "ls -l"}, "ls -l"},
        {{"powershell", "-CommandWithArgs", "ls -l"}, "ls -l"},
        {{"powershell", "/Command", "ls -l"}, "ls -l"},
        {{"powershell", "/CommandWithArgs", "ls -l"}, "ls -l"},
        {{"powershell", "--Command", "ls -l"}, "ls -l"},
        {{"powershell", "--CommandWithArgs", "ls -l"}, "ls -l"},
        {{"powershell", "-command", "ls -l"}, "ls -l"},
        {{"powershell", "-commandwithargs", "ls -l"}, "ls -l"},
        {{"powershell", "/command", "ls -l"}, "ls -l"},
        {{"powershell", "/commandwithargs", "ls -l"}, "ls -l"},
        {{"powershell", "--command", "ls -l"}, "ls -l"},
        {{"powershell", "--commandwithargs", "ls -l"}, "ls -l"},

        {{"pwsh", "-Command", "ls -l"}, "ls -l"},
        {{"pwsh", "-CommandWithArgs", "ls -l"}, "ls -l"},
        {{"pwsh", "/Command", "ls -l"}, "ls -l"},
        {{"pwsh", "/CommandWithArgs", "ls -l"}, "ls -l"},
        {{"pwsh", "--Command", "ls -l"}, "ls -l"},
        {{"pwsh", "--CommandWithArgs", "ls -l"}, "ls -l"},
        {{"pwsh", "-command", "ls -l"}, "ls -l"},
        {{"pwsh", "-commandwithargs", "ls -l"}, "ls -l"},
        {{"pwsh", "/command", "ls -l"}, "ls -l"},
        {{"pwsh", "/commandwithargs", "ls -l"}, "ls -l"},
        {{"pwsh", "--command", "ls -l"}, "ls -l"},
        {{"pwsh", "--commandwithargs", "ls -l"}, "ls -l"},
    };

    for (const auto &[resource, param] : samples) {
        auto root = object_builder_da::map({{"server.request.query", param}});

        auto array = root.emplace("server.sys.exec.cmd", object_builder_da::array());

        std::string resource_str = generate_resource_string(resource);
        for (const auto &arg : resource) { array.emplace_back(arg); }

        auto store = test::make_store();
        store.insert_and_apply(std::move(root));

        ddwaf::timer deadline{2s};
        condition_cache cache;
        ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline));

        EXPECT_TRUE(cache.match);
        EXPECT_STRV(cache.match->args[0].address, "server.sys.exec.cmd");
        EXPECT_STR(cache.match->args[0].resolved, resource_str);
        EXPECT_TRUE(cache.match->args[0].key_path.empty());

        EXPECT_STRV(cache.match->args[1].address, "server.request.query");
        EXPECT_STR(cache.match->args[1].resolved, param);
        EXPECT_TRUE(cache.match->args[1].key_path.empty());

        EXPECT_STR(cache.match->highlights[0], param);
    }
}

TEST(TestCmdiDetector, WindowsShellInjection)
{
    system_platform_override spo{platform::windows};

    cmdi_detector cond{{gen_param_def("server.sys.exec.cmd", "server.request.query")}};

    std::vector<std::pair<std::vector<std::string>, std::string>> samples{
        {{R"(C:\windows\system32\WindowsPowerShell\v1.0\powershell.exe)", "-Command", "ls -l"},
            "ls -l"},
        {{R"(C:\WINDOWS\SYSTEM32\WINDOWSPOWERSHELL\V1.0\POWERSHELL.EXE)", "-Command", "ls -l"},
            "ls -l"},
        {{R"(C:/windows/system32/WindowsPowerShell/v1.0/powershell.exe)", "-Command", "ls -l"},
            "ls -l"},
        {{R"(C:/WINDOWS/SYSTEM32/WINDOWSPOWERSHELL/V1.0/POWERSHELL.EXE)", "-Command", "ls -l"},
            "ls -l"},
        {{R"(C:\\windows\\system32\\WindowsPowerShell\\v1.0\\powershell.exe)", "-Command", "ls -l"},
            "ls -l"},
        {{R"(C:\\WINDOWS\\SYSTEM32\\WINDOWSPOWERSHELL\\V1.0\\POWERSHELL.EXE)", "-Command", "ls -l"},
            "ls -l"},
        {{R"(C://windows//system32//WindowsPowerShell//v1.0//powershell.exe)", "-Command", "ls -l"},
            "ls -l"},
        {{R"(C://WINDOWS//SYSTEM32//WINDOWSPOWERSHELL//V1.0//POWERSHELL.EXE)", "-Command", "ls -l"},
            "ls -l"},
        {{R"(powershell.exe)", "-Command", "ls -l"}, "ls -l"},
        {{R"(POWERSHELL.EXE)", "-Command", "ls -l"}, "ls -l"},
        {{R"(powershell)", "-Command", "ls -l"}, "ls -l"},
        {{R"(POWERSHELL)", "-Command", "ls -l"}, "ls -l"},

        {{R"(powershell.exe)", "-Command", R"("ls -l")"}, "ls -l"},
        {{R"(POWERSHELL.EXE)", "-Command", R"("ls -l")"}, "ls -l"},
        {{R"(powershell)", "-Command", R"("ls -l")"}, "ls -l"},
        {{R"(POWERSHELL)", "-Command", R"("ls -l")"}, "ls -l"},

        {{R"(powershell.exe)", "-Command", R"("ls -l")"}, R"("ls -l")"},
        {{R"(POWERSHELL.EXE)", "-Command", R"("ls -l")"}, R"("ls -l")"},
        {{R"(powershell)", "-Command", R"("ls -l")"}, R"("ls -l")"},
        {{R"(POWERSHELL)", "-Command", R"("ls -l")"}, R"("ls -l")"},

        {{R"(powershell.exe)", "-Command", R"('ls -l')"}, "ls -l"},
        {{R"(POWERSHELL.EXE)", "-Command", R"('ls -l')"}, "ls -l"},
        {{R"(powershell)", "-Command", R"('ls -l')"}, "ls -l"},
        {{R"(POWERSHELL)", "-Command", R"('ls -l')"}, "ls -l"},

        {{R"(powershell.exe)", "-CommandWithArgs", R"('ls -l')"}, "ls -l"},
        {{R"(POWERSHELL.EXE)", "-CommandWithArgs", R"('ls -l')"}, "ls -l"},
        {{R"(powershell)", "-CommandWithArgs", R"('ls -l')"}, "ls -l"},
        {{R"(POWERSHELL)", "-CommandWithArgs", R"('ls -l')"}, "ls -l"},

        {{R"(powershell.exe)", "/Command", R"('ls -l')"}, "ls -l"},
        {{R"(POWERSHELL.EXE)", "/CommandWithArgs", R"('ls -l')"}, "ls -l"},
        {{R"(powershell)", "/command", R"('ls -l')"}, "ls -l"},
        {{R"(POWERSHELL)", "/commandWithArgs", R"('ls -l')"}, "ls -l"},

        {{R"(pwsh)", "/Command", R"('ls -l')"}, "ls -l"},
        {{R"(pwSh)", "/commandWithArgs", R"('ls -l')"}, "ls -l"},
        {{R"(PWsh)", "-command", R"('ls -l')"}, "ls -l"},
        {{R"(pwsh)", "-commandWithArgs", R"('ls -l')"}, "ls -l"},
    };

    for (const auto &[resource, param] : samples) {
        auto root = object_builder_da::map({{"server.request.query", param}});

        auto array = root.emplace("server.sys.exec.cmd", object_builder_da::array());

        std::string resource_str = generate_resource_string(resource);
        for (const auto &arg : resource) { array.emplace_back(arg); }

        auto store = test::make_store();
        store.insert_and_apply(std::move(root));

        ddwaf::timer deadline{2s};
        condition_cache cache;
        ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline));

        EXPECT_TRUE(cache.match);
        EXPECT_STRV(cache.match->args[0].address, "server.sys.exec.cmd");
        EXPECT_STR(cache.match->args[0].resolved, resource_str);
        EXPECT_TRUE(cache.match->args[0].key_path.empty());

        EXPECT_STRV(cache.match->args[1].address, "server.request.query");
        EXPECT_STR(cache.match->args[1].resolved, param);
        EXPECT_TRUE(cache.match->args[1].key_path.empty());

        EXPECT_STR(cache.match->highlights[0], param);
    }
}

TEST(TestCmdiDetector, ExecutableInjectionMultipleArguments)
{
    cmdi_detector cond{{gen_param_def("server.sys.exec.cmd", "server.request.query")}};

    std::vector<std::string> resource{"/usr/bin/halt", "-h"};
    std::unordered_map<std::string, std::string> params{
        {"halt", "bin"}, {"-h", "usr"}, {"executable", "/usr/bin/halt"}};
    std::string resource_str = generate_resource_string(resource);

    auto root = object_builder_da::map();
    auto array = root.emplace("server.sys.exec.cmd", object_builder_da::array());

    for (const auto &arg : resource) { array.emplace_back(arg); }

    auto map = root.emplace("server.request.query", object_builder_da::map());
    for (const auto &[key, value] : params) { map.emplace(key, value); }

    auto store = test::make_store();
    store.insert_and_apply(std::move(root));

    ddwaf::timer deadline{2s};
    condition_cache cache;
    ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline));

    EXPECT_TRUE(cache.match);
    EXPECT_STRV(cache.match->args[0].address, "server.sys.exec.cmd");
    EXPECT_STR(cache.match->args[0].resolved, resource_str);
    EXPECT_TRUE(cache.match->args[0].key_path.empty());

    EXPECT_STRV(cache.match->args[1].address, "server.request.query");
    EXPECT_STR(cache.match->args[1].resolved, "/usr/bin/halt");
    EXPECT_STR(std::get<std::string_view>(cache.match->args[1].key_path[0]), "executable");

    EXPECT_STR(cache.match->highlights[0], "/usr/bin/halt");
}

TEST(TestCmdiDetector, EmptyExecutable)
{
    cmdi_detector cond{{gen_param_def("server.sys.exec.cmd", "server.request.query")}};

    std::vector<std::string> resource{"", "-h"};
    std::unordered_map<std::string, std::string> params{
        {"halt", "bin"}, {"-h", "usr"}, {"executable", "/usr/bin/halt"}};

    auto root = object_builder_da::map();
    auto array = root.emplace("server.sys.exec.cmd", object_builder_da::array());

    for (const auto &arg : resource) { array.emplace_back(arg); }

    auto map = root.emplace("server.request.query", object_builder_da::map());
    for (const auto &[key, value] : params) { map.emplace(key, value); }

    auto store = test::make_store();
    store.insert_and_apply(std::move(root));

    ddwaf::timer deadline{2s};
    condition_cache cache;
    ASSERT_FALSE(cond.eval(cache, store, {}, {}, deadline));
}

TEST(TestCmdiDetector, ShellInjectionMultipleArguments)
{
    cmdi_detector cond{{gen_param_def("server.sys.exec.cmd", "server.request.query")}};

    std::vector<std::string> resource{"/usr/bin/sh", "-c", "ls -l $file; $(cat /etc/passwd)"};
    std::unordered_map<std::string, std::string> params{
        {"-l $file", "bin"}, {"-h", "usr"}, {"shell", "; $(cat /etc/passwd)"}};

    std::string resource_str = generate_resource_string(resource);

    auto root = object_builder_da::map();
    auto array = root.emplace("server.sys.exec.cmd", object_builder_da::array());

    for (const auto &arg : resource) { array.emplace_back(arg); }

    auto map = root.emplace("server.request.query", object_builder_da::map());
    for (const auto &[key, value] : params) { map.emplace(key, value); }

    auto store = test::make_store();
    store.insert_and_apply(std::move(root));

    ddwaf::timer deadline{2s};
    condition_cache cache;
    ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline));

    EXPECT_TRUE(cache.match);
    EXPECT_STRV(cache.match->args[0].address, "server.sys.exec.cmd");
    EXPECT_STR(cache.match->args[0].resolved, resource_str);
    EXPECT_TRUE(cache.match->args[0].key_path.empty());

    EXPECT_STRV(cache.match->args[1].address, "server.request.query");
    EXPECT_STR(cache.match->args[1].resolved, "; $(cat /etc/passwd)");
    EXPECT_STR(std::get<std::string_view>(cache.match->args[1].key_path[0]), "shell");

    EXPECT_STR(cache.match->highlights[0], "; $(cat /etc/passwd)");
}

// Generates the parameter definition of a two-argument detector, applying the
// given transformers to the second (params) argument only
std::vector<condition_parameter> gen_param_def_with_transformers(
    std::string_view resource, std::string_view params, std::vector<transformer_id> transformers)
{
    return {condition_parameter{{condition_target{
                .name = std::string{resource}, .index = get_target_index(resource)}}},
        condition_parameter{{condition_target{.name = std::string{params},
            .index = get_target_index(params),
            .key_path = {},
            .transformers = std::move(transformers)}}}};
}

owned_object gen_exec_root(const std::vector<std::string> &resource, std::string_view param)
{
    auto root = object_builder_da::map({{"server.request.query", param}});
    auto array = root.emplace("server.sys.exec.cmd", object_builder_da::array());
    for (const auto &arg : resource) { array.emplace_back(arg); }
    return root;
}

TEST(TestCmdiDetector, NoMatchWithoutTransformer)
{
    system_platform_override spo{platform::linux};

    cmdi_detector cond{{gen_param_def("server.sys.exec.cmd", "server.request.query")}};

    {
        auto root = gen_exec_root({"/usr/bin/curl", "http://malicious"}, "%2Fusr%2Fbin%2Fcurl");

        auto store = test::make_store();
        store.insert_and_apply(std::move(root));

        ddwaf::timer deadline{2s};
        condition_cache cache;
        EXPECT_FALSE(cond.eval(cache, store, {}, {}, deadline));
        EXPECT_FALSE(cache.match);
    }

    {
        auto root = gen_exec_root({"/bin/sh", "-c", "ls -l"}, "ls%20-l");

        auto store = test::make_store();
        store.insert_and_apply(std::move(root));

        ddwaf::timer deadline{2s};
        condition_cache cache;
        EXPECT_FALSE(cond.eval(cache, store, {}, {}, deadline));
        EXPECT_FALSE(cache.match);
    }
}

TEST(TestCmdiDetector, MatchExecutableWithTransformer)
{
    system_platform_override spo{platform::linux};

    cmdi_detector cond{gen_param_def_with_transformers(
        "server.sys.exec.cmd", "server.request.query", {transformer_id::url_decode})};

    auto root = gen_exec_root({"/usr/bin/curl", "http://malicious"}, "%2Fusr%2Fbin%2Fcurl");

    auto store = test::make_store();
    store.insert_and_apply(std::move(root));

    ddwaf::timer deadline{2s};
    condition_cache cache;
    ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline));

    ASSERT_TRUE(cache.match);
    EXPECT_STRV(cache.match->args[0].address, "server.sys.exec.cmd");
    EXPECT_STR(cache.match->args[0].resolved, R"(/usr/bin/curl "http://malicious")");

    EXPECT_STRV(cache.match->args[1].address, "server.request.query");
    // The reported parameter is the transformed one
    EXPECT_STR(cache.match->args[1].resolved, "/usr/bin/curl");
    EXPECT_STR(cache.match->highlights[0], "/usr/bin/curl");
}

TEST(TestCmdiDetector, MatchShellCommandWithTransformer)
{
    system_platform_override spo{platform::linux};

    cmdi_detector cond{gen_param_def_with_transformers(
        "server.sys.exec.cmd", "server.request.query", {transformer_id::url_decode})};

    auto root = gen_exec_root({"/bin/sh", "-c", "ls -l"}, "ls%20-l");

    auto store = test::make_store();
    store.insert_and_apply(std::move(root));

    ddwaf::timer deadline{2s};
    condition_cache cache;
    ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline));

    ASSERT_TRUE(cache.match);
    EXPECT_STRV(cache.match->args[0].address, "server.sys.exec.cmd");
    EXPECT_STR(cache.match->args[0].resolved, R"(/bin/sh "-c" "ls -l")");

    EXPECT_STRV(cache.match->args[1].address, "server.request.query");
    EXPECT_STR(cache.match->args[1].resolved, "ls -l");
    EXPECT_STR(cache.match->highlights[0], "ls -l");
}

TEST(TestCmdiDetector, MatchWithMultipleTransformers)
{
    system_platform_override spo{platform::linux};

    cmdi_detector cond{gen_param_def_with_transformers("server.sys.exec.cmd",
        "server.request.query", {transformer_id::base64_decode, transformer_id::url_decode})};

    {
        // base64("%2Fusr%2Fbin%2Fcurl")
        auto root =
            gen_exec_root({"/usr/bin/curl", "http://malicious"}, "JTJGdXNyJTJGYmluJTJGY3VybA==");

        auto store = test::make_store();
        store.insert_and_apply(std::move(root));

        ddwaf::timer deadline{2s};
        condition_cache cache;
        ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline));
        EXPECT_STR(cache.match->highlights[0], "/usr/bin/curl");
    }

    {
        // base64("ls%20-l")
        auto root = gen_exec_root({"/bin/sh", "-c", "ls -l"}, "bHMlMjAtbA==");

        auto store = test::make_store();
        store.insert_and_apply(std::move(root));

        ddwaf::timer deadline{2s};
        condition_cache cache;
        ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline));
        EXPECT_STR(cache.match->highlights[0], "ls -l");
    }
}

// When the transformers leave the parameter untouched, the original value must
// still be evaluated
TEST(TestCmdiDetector, MatchWithUnappliedTransformer)
{
    system_platform_override spo{platform::linux};

    cmdi_detector cond{gen_param_def_with_transformers(
        "server.sys.exec.cmd", "server.request.query", {transformer_id::url_decode})};

    {
        auto root = gen_exec_root({"/usr/bin/curl", "http://malicious"}, "/usr/bin/curl");

        auto store = test::make_store();
        store.insert_and_apply(std::move(root));

        ddwaf::timer deadline{2s};
        condition_cache cache;
        ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline));
        EXPECT_STR(cache.match->highlights[0], "/usr/bin/curl");
    }

    {
        auto root = gen_exec_root({"/bin/sh", "-c", "ls -l"}, "ls -l");

        auto store = test::make_store();
        store.insert_and_apply(std::move(root));

        ddwaf::timer deadline{2s};
        condition_cache cache;
        ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline));
        EXPECT_STR(cache.match->highlights[0], "ls -l");
    }
}

// Every parameter within the container must be transformed independently
TEST(TestCmdiDetector, MatchWithTransformerWithinContainer)
{
    system_platform_override spo{platform::linux};

    cmdi_detector cond{gen_param_def_with_transformers(
        "server.sys.exec.cmd", "server.request.query", {transformer_id::url_decode})};

    auto root = object_builder_da::map({{"server.request.query",
        object_builder_da::map({{"harmless", "not+an+injection"}, {"cmd", "ls%20-l"}})}});
    auto array = root.emplace("server.sys.exec.cmd", object_builder_da::array());
    array.emplace_back("/bin/sh");
    array.emplace_back("-c");
    array.emplace_back("ls -l");

    auto store = test::make_store();
    store.insert_and_apply(std::move(root));

    ddwaf::timer deadline{2s};
    condition_cache cache;
    ASSERT_TRUE(cond.eval(cache, store, {}, {}, deadline));

    ASSERT_TRUE(cache.match);
    EXPECT_STR(cache.match->highlights[0], "ls -l");
    ASSERT_EQ(cache.match->args[1].key_path.size(), 1);
    EXPECT_STR(std::get<std::string_view>(cache.match->args[1].key_path[0]), "cmd");
}

// The resource is never transformed, only the parameters
TEST(TestCmdiDetector, ResourceNotTransformed)
{
    system_platform_override spo{platform::linux};

    cmdi_detector cond{{condition_parameter{{condition_target{.name = "server.sys.exec.cmd",
                            .index = get_target_index("server.sys.exec.cmd"),
                            .key_path = {},
                            .transformers = {transformer_id::url_decode}}}},
        condition_parameter{{condition_target{
            .name = "server.request.query", .index = get_target_index("server.request.query")}}}}};

    auto root = gen_exec_root({"%2Fbin%2Fsh", "-c", "ls%20-l"}, "ls -l");

    auto store = test::make_store();
    store.insert_and_apply(std::move(root));

    ddwaf::timer deadline{2s};
    condition_cache cache;
    EXPECT_FALSE(cond.eval(cache, store, {}, {}, deadline));
    EXPECT_FALSE(cache.match);
}

// A parameter reduced to an empty string by the transformers must not be
// considered an injection
TEST(TestCmdiDetector, NoMatchOnEmptyTransformedParameter)
{
    system_platform_override spo{platform::linux};

    cmdi_detector cond{gen_param_def_with_transformers(
        "server.sys.exec.cmd", "server.request.query", {transformer_id::remove_nulls})};

    const std::string nulls("\0\0\0\0", 4);
    auto root = gen_exec_root({"/bin/sh", "-c", "ls"}, nulls);

    auto store = test::make_store();
    store.insert_and_apply(std::move(root));

    ddwaf::timer deadline{2s};
    condition_cache cache;
    EXPECT_FALSE(cond.eval(cache, store, {}, {}, deadline));
    EXPECT_FALSE(cache.match);
}

// A parameter reduced to an empty string by the transformers leaves a
// cow_string with no underlying buffer; feeding it to the shell command lookup
// must not abort the evaluation
TEST(TestCmdiDetector, CommentOnlyTransformedParameter)
{
    system_platform_override spo{platform::linux};

    cmdi_detector cond{gen_param_def_with_transformers(
        "server.sys.exec.cmd", "server.request.query", {transformer_id::remove_comments})};

    auto root = gen_exec_root({"/bin/sh", "-c", "ls -l"}, "#");

    auto store = test::make_store();
    store.insert_and_apply(std::move(root));

    ddwaf::timer deadline{2s};
    condition_cache cache;
    EXPECT_NO_THROW(EXPECT_FALSE(cond.eval(cache, store, {}, {}, deadline)));
    EXPECT_FALSE(cache.match);
}

// Parameters which can't be transformed are skipped within the iterator, so the
// deadline must be honoured even when the container holds no strings at all
TEST(TestCmdiDetector, TimeoutWithNonStringParams)
{
    system_platform_override spo{platform::linux};

    cmdi_detector cond{gen_param_def_with_transformers(
        "server.sys.exec.cmd", "server.request.query", {transformer_id::url_decode})};

    auto root = object_builder_da::map();
    auto params = root.emplace("server.request.query", object_builder_da::array());
    for (unsigned i = 0; i < 1024; ++i) { params.emplace_back(owned_object::make_signed(i)); }
    auto array = root.emplace("server.sys.exec.cmd", object_builder_da::array());
    array.emplace_back("/bin/sh");
    array.emplace_back("-c");
    array.emplace_back("ls -l");

    auto store = test::make_store();
    store.insert_and_apply(std::move(root));

    ddwaf::timer deadline{0s};
    condition_cache cache;
    EXPECT_THROW(cond.eval(cache, store, {}, {}, deadline), ddwaf::timeout_exception);
}

} // namespace
