from typing import Union

from selenium.common import StaleElementReferenceException, WebDriverException
from selenium.webdriver.remote.webelement import WebElement


class text_to_be_present_in_element:
    """Wait condition succeeding when `text_` appears in any matching locator element."""

    def __init__(self, locators, text_):
        if not isinstance(locators, list):
            locators = [locators]
        self.locators = locators
        self.text = text_

    def __call__(self, driver):
        for locator in self.locators:
            try:
                element = driver.find_element(*locator)
                if self.text in element.text:
                    return element
            except StaleElementReferenceException:
                continue
        return False


def any_of(*expected_conditions):
    """Return the first truthy condition result across all expected conditions."""

    def any_of_condition(driver) -> Union[WebElement, bool]:
        for expected_condition in expected_conditions:
            try:
                result = expected_condition(driver)
                if result:
                    return result
            except WebDriverException:
                pass
        return False

    return any_of_condition
