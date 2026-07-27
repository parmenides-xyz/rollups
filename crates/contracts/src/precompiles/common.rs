crate::sol! {
    #[derive(Debug)]
    error Unauthorized();

    #[derive(Debug, PartialEq, Eq)]
    error UnknownFunctionSelector(bytes4 selector);
}
